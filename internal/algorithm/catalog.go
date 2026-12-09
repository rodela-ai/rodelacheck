package algorithm

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Migration struct {
	DeprecatedAfter string `yaml:"deprecated_after,omitempty" json:"deprecated_after,omitempty"`
	DisallowedAfter string `yaml:"disallowed_after,omitempty" json:"disallowed_after,omitempty"`
}

type Algorithm struct {
	ID         string     `yaml:"id" json:"id"`
	Name       string     `yaml:"name" json:"name"`
	Family     Family     `yaml:"family" json:"family"`
	Status     Status     `yaml:"status" json:"status"`
	Aliases    []string   `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Standards  []string   `yaml:"standards,omitempty" json:"standards,omitempty"`
	References []string   `yaml:"references,omitempty" json:"references,omitempty"`
	Notes      string     `yaml:"notes,omitempty" json:"notes,omitempty"`
	Migration  *Migration `yaml:"migration,omitempty" json:"migration,omitempty"`
}

type catalogFile struct {
	Version    int         `yaml:"version"`
	Updated    string      `yaml:"updated"`
	Algorithms []Algorithm `yaml:"algorithms"`
}

type Catalog struct {
	Version int
	Updated string
	byID    map[string]Algorithm
	byAlias map[string]Algorithm
	all     []Algorithm
}

func LoadCatalog(r io.Reader) (*Catalog, error) {
	var file catalogFile
	decoder := yaml.NewDecoder(r)
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode catalog: %w", err)
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("unsupported catalog version %d", file.Version)
	}
	catalog := &Catalog{
		Version: file.Version,
		Updated: file.Updated,
		byID:    make(map[string]Algorithm, len(file.Algorithms)),
		byAlias: make(map[string]Algorithm),
	}
	for _, algorithm := range file.Algorithms {
		if err := catalog.add(algorithm); err != nil {
			return nil, err
		}
	}
	sort.Slice(catalog.all, func(i, j int) bool { return catalog.all[i].ID < catalog.all[j].ID })
	return catalog, nil
}

func LoadCatalogFS(fsys fs.FS, name string) (*Catalog, error) {
	file, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return LoadCatalog(file)
}

func LoadCatalogFile(path string) (*Catalog, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return LoadCatalog(file)
}

func LoadCatalogBytes(data []byte) (*Catalog, error) {
	return LoadCatalog(strings.NewReader(string(data)))
}

func (c *Catalog) add(algorithm Algorithm) error {
	if strings.TrimSpace(algorithm.ID) == "" {
		return fmt.Errorf("catalog: empty algorithm id")
	}
	if strings.TrimSpace(algorithm.Name) == "" {
		return fmt.Errorf("%s: empty name", algorithm.ID)
	}
	if !algorithm.Family.Valid() {
		return fmt.Errorf("%s: invalid family %q", algorithm.ID, algorithm.Family)
	}
	if !algorithm.Status.Valid() {
		return fmt.Errorf("%s: invalid status %q", algorithm.ID, algorithm.Status)
	}
	if len(algorithm.References) == 0 {
		return fmt.Errorf("%s: at least one reference is required", algorithm.ID)
	}
	if _, exists := c.byID[algorithm.ID]; exists {
		return fmt.Errorf("duplicate algorithm id %q", algorithm.ID)
	}
	c.byID[algorithm.ID] = algorithm
	c.all = append(c.all, algorithm)
	for _, alias := range append([]string{algorithm.ID}, algorithm.Aliases...) {
		normalized := normalizeAlias(alias)
		if normalized == "" {
			continue
		}
		if existing, exists := c.byAlias[normalized]; exists && existing.ID != algorithm.ID {
			return fmt.Errorf("alias %q maps to both %s and %s", alias, existing.ID, algorithm.ID)
		}
		c.byAlias[normalized] = algorithm
	}
	return nil
}

func normalizeAlias(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func (c *Catalog) Lookup(alias string) (Algorithm, bool) {
	if c == nil {
		return Algorithm{}, false
	}
	algorithm, ok := c.byAlias[normalizeAlias(alias)]
	return algorithm, ok
}

func (c *Catalog) ByID(id string) (Algorithm, bool) {
	if c == nil {
		return Algorithm{}, false
	}
	algorithm, ok := c.byID[id]
	return algorithm, ok
}

func (c *Catalog) All() []Algorithm {
	if c == nil {
		return nil
	}
	out := make([]Algorithm, len(c.all))
	copy(out, c.all)
	return out
}

func (c *Catalog) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Version    int         `json:"version"`
		Updated    string      `json:"updated"`
		Algorithms []Algorithm `json:"algorithms"`
	}{c.Version, c.Updated, c.All()})
}
