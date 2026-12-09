package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rodelacheck.yaml")
	content := `profile: cnsa2
checks:
  - ssh.version_old
exclude:
  - deps.go_old
fail_on: critical
ignore:
  - vendor/**
severity_overrides:
  deps.go_old: critical
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profile != "cnsa2" || cfg.FailOn != "critical" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	overrides, err := cfg.ParsedSeverityOverrides()
	if err != nil {
		t.Fatal(err)
	}
	if overrides["deps.go_old"] != "critical" {
		t.Fatalf("severity override not parsed: %+v", overrides)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rodelacheck.yaml")
	if err := os.WriteFile(path, []byte("unknown: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for unknown field")
	}
}
