package all

import (
	"strings"
	"testing"
)

func TestRegistryHasThirtyChecks(t *testing.T) {
	r, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	checks := r.All()
	if len(checks) != 30 {
		t.Fatalf("got %d checks, want 30", len(checks))
	}
	families := map[string]int{}
	profiles := map[string]bool{
		"nist":          false,
		"cnsa2":         false,
		"ai-resilience": false,
		"auth-2029":     false,
	}
	for _, c := range checks {
		meta := c.Meta()
		prefix := strings.SplitN(meta.ID, ".", 2)[0]
		expectedPrefix := meta.Family
		if meta.Family == "linux-supply" {
			expectedPrefix = "linux"
		}
		if prefix != expectedPrefix {
			t.Errorf("%s: family %q does not match ID prefix %q", meta.ID, meta.Family, prefix)
		}
		families[meta.Family]++
		for _, profile := range meta.Profiles {
			if _, ok := profiles[profile]; ok {
				profiles[profile] = true
			}
		}
	}
	if len(families) != 5 {
		t.Errorf("got %d families, want 5: %v", len(families), families)
	}
	for profile, found := range profiles {
		if !found {
			t.Errorf("profile %q has no checks", profile)
		}
	}
}
