package check

import (
	"fmt"
	"sort"
	"strings"
)

type Registry struct {
	byID map[string]Check
}

func NewRegistry() *Registry {
	return &Registry{byID: make(map[string]Check)}
}

func (r *Registry) Register(c Check) error {
	if c == nil {
		return fmt.Errorf("nil check")
	}
	meta := c.Meta()
	if meta.Confidence == "" {
		meta.Confidence = ConfidenceMedium
	}
	if err := ValidateMetadata(meta); err != nil {
		return err
	}
	if _, exists := r.byID[meta.ID]; exists {
		return fmt.Errorf("duplicate check ID %q", meta.ID)
	}
	r.byID[meta.ID] = c
	return nil
}

func (r *Registry) All() []Check {
	ids := r.IDs()
	checks := make([]Check, 0, len(ids))
	for _, id := range ids {
		checks = append(checks, r.byID[id])
	}
	return checks
}

func (r *Registry) IDs() []string {
	ids := make([]string, 0, len(r.byID))
	for id := range r.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (r *Registry) Get(id string) (Check, bool) {
	c, ok := r.byID[id]
	return c, ok
}

func (r *Registry) Profile(name string) ([]Check, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "all" || name == "default" {
		return r.All(), nil
	}
	var checks []Check
	for _, c := range r.All() {
		for _, profile := range c.Meta().Profiles {
			if profile == name {
				checks = append(checks, c)
				break
			}
		}
	}
	if len(checks) == 0 {
		return nil, fmt.Errorf("unknown profile %q", name)
	}
	return checks, nil
}

func (r *Registry) Select(profile string, include, exclude []string) ([]Check, error) {
	var selected []Check
	if len(include) > 0 {
		seen := make(map[string]struct{}, len(include))
		for _, id := range include {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if _, duplicate := seen[id]; duplicate {
				continue
			}
			seen[id] = struct{}{}
			c, ok := r.Get(id)
			if !ok {
				return nil, fmt.Errorf("unknown check ID %q", id)
			}
			selected = append(selected, c)
		}
	} else {
		var err error
		selected, err = r.Profile(profile)
		if err != nil {
			return nil, err
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no checks selected")
	}
	excluded := make(map[string]struct{}, len(exclude))
	for _, id := range exclude {
		id = strings.TrimSpace(id)
		if id != "" {
			excluded[id] = struct{}{}
		}
	}
	filtered := selected[:0]
	for _, c := range selected {
		if _, drop := excluded[c.Meta().ID]; drop {
			continue
		}
		filtered = append(filtered, c)
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("all selected checks were excluded")
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].Meta().ID < filtered[j].Meta().ID
	})
	return filtered, nil
}
