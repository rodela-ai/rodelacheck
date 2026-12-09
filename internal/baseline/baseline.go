package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

const Version = 1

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

func Save(path string, findings []check.Finding) error {
	b := New(findings)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func New(findings []check.Finding) Baseline {
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		seen[Fingerprint(finding)] = struct{}{}
	}
	fingerprints := make([]string, 0, len(seen))
	for fingerprint := range seen {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)
	return Baseline{Version: Version, Fingerprints: fingerprints}
}

func Fingerprint(finding check.Finding) string {
	evidence := normalize(finding.Evidence)
	if evidence == "" {
		evidence = normalize(finding.Message)
	}
	sum := sha256.Sum256([]byte(finding.CheckID + "|" + finding.Path + "|" + evidence))
	return hex.EncodeToString(sum[:])
}

func Filter(findings []check.Finding, b *Baseline) ([]check.Finding, int) {
	if b == nil || len(b.Fingerprints) == 0 {
		return findings, 0
	}
	known := make(map[string]struct{}, len(b.Fingerprints))
	for _, fingerprint := range b.Fingerprints {
		known[fingerprint] = struct{}{}
	}
	out := make([]check.Finding, 0, len(findings))
	hidden := 0
	for _, finding := range findings {
		if _, ok := known[Fingerprint(finding)]; ok {
			hidden++
			continue
		}
		out = append(out, finding)
	}
	return out, hidden
}

func normalize(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
}

var ErrNotFound = errors.New("baseline not found")
