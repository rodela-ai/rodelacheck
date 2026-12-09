package algorithm

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

type Pattern struct {
	ID         string
	Artifact   Kind
	Languages  []string
	Globs      []string
	Regex      string
	Algorithm  string
	Context    string
	Confidence check.Confidence
	Message    string
	Source     string
	Reviewed   string

	re    *regexp.Regexp
	globs *check.GlobSet
}

type patternFile struct {
	Version  int            `yaml:"version"`
	Patterns []patternEntry `yaml:"patterns"`
}

type patternEntry struct {
	ID         string   `yaml:"id"`
	Artifact   string   `yaml:"artifact"`
	Languages  []string `yaml:"languages"`
	Globs      []string `yaml:"globs"`
	Regex      string   `yaml:"regex"`
	Algorithm  string   `yaml:"algorithm"`
	Context    string   `yaml:"context"`
	Confidence string   `yaml:"confidence"`
	Message    string   `yaml:"message"`
	Source     string   `yaml:"source"`
	Reviewed   string   `yaml:"reviewed"`
}

type PatternSet struct {
	byKind map[Kind][]Pattern
	ids    []string
}

func LoadPatternsFS(fsys fs.FS, dir string, catalog *Catalog) (*PatternSet, error) {
	set := &PatternSet{byKind: make(map[Kind][]Pattern)}
	seen := make(map[string]bool)
	err := fs.WalkDir(fsys, dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".yaml") {
			return nil
		}
		file, err := fsys.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		var decoded patternFile
		decoder := yaml.NewDecoder(file)
		decoder.KnownFields(true)
		if err := decoder.Decode(&decoded); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if decoded.Version != 1 {
			return fmt.Errorf("%s: unsupported pattern version %d", path, decoded.Version)
		}
		for _, entry := range decoded.Patterns {
			pattern, err := compilePattern(entry, catalog)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if seen[pattern.ID] {
				return fmt.Errorf("%s: duplicate pattern id %q", path, pattern.ID)
			}
			seen[pattern.ID] = true
			set.byKind[pattern.Artifact] = append(set.byKind[pattern.Artifact], pattern)
			set.ids = append(set.ids, pattern.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(set.ids)
	for kind := range set.byKind {
		sort.Slice(set.byKind[kind], func(i, j int) bool {
			return set.byKind[kind][i].ID < set.byKind[kind][j].ID
		})
	}
	if len(set.ids) == 0 {
		return nil, fmt.Errorf("no patterns found in %s", dir)
	}
	return set, nil
}

func compilePattern(entry patternEntry, catalog *Catalog) (Pattern, error) {
	if strings.TrimSpace(entry.ID) == "" {
		return Pattern{}, fmt.Errorf("pattern has empty id")
	}
	kind := Kind(entry.Artifact)
	if !kind.Valid() {
		return Pattern{}, fmt.Errorf("%s: invalid artifact %q", entry.ID, entry.Artifact)
	}
	if strings.TrimSpace(entry.Source) == "" || strings.TrimSpace(entry.Reviewed) == "" {
		return Pattern{}, fmt.Errorf("%s: source and reviewed are required", entry.ID)
	}
	if strings.TrimSpace(entry.Regex) == "" {
		return Pattern{}, fmt.Errorf("%s: empty regex", entry.ID)
	}
	re, err := regexp.Compile(entry.Regex)
	if err != nil {
		return Pattern{}, fmt.Errorf("%s: invalid regex: %w", entry.ID, err)
	}
	if _, ok := catalog.ByID(entry.Algorithm); !ok {
		return Pattern{}, fmt.Errorf("%s: unknown algorithm %q", entry.ID, entry.Algorithm)
	}
	confidence := check.Confidence(strings.ToLower(strings.TrimSpace(entry.Confidence)))
	if confidence == "" {
		confidence = check.ConfidenceMedium
	}
	if !confidence.Valid() {
		return Pattern{}, fmt.Errorf("%s: invalid confidence %q", entry.ID, entry.Confidence)
	}
	globs, err := check.NewGlobSet(entry.Globs)
	if err != nil {
		return Pattern{}, fmt.Errorf("%s: %w", entry.ID, err)
	}
	message := entry.Message
	if message == "" {
		message = "Algorithm usage detected."
	}
	context := entry.Context
	if context == "" {
		context = string(kind)
	}
	return Pattern{
		ID:         entry.ID,
		Artifact:   kind,
		Languages:  append([]string(nil), entry.Languages...),
		Globs:      append([]string(nil), entry.Globs...),
		Regex:      entry.Regex,
		Algorithm:  entry.Algorithm,
		Context:    context,
		Confidence: confidence,
		Message:    message,
		Source:     entry.Source,
		Reviewed:   entry.Reviewed,
		re:         re,
		globs:      globs,
	}, nil
}

func (p *PatternSet) Select(kind Kind, path string) []Pattern {
	if p == nil {
		return nil
	}
	var out []Pattern
	for _, pattern := range p.byKind[kind] {
		if pattern.globs.Match(path) {
			out = append(out, pattern)
		}
	}
	return out
}

func (p *PatternSet) Lookup(id string) (Pattern, bool) {
	if p == nil {
		return Pattern{}, false
	}
	for _, patterns := range p.byKind {
		for _, pattern := range patterns {
			if pattern.ID == id {
				return pattern, true
			}
		}
	}
	return Pattern{}, false
}

func (p *PatternSet) IDs() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p.ids))
	copy(out, p.ids)
	return out
}

func (p Pattern) Match(content []byte) [][]int {
	return p.re.FindAllIndex(content, -1)
}
