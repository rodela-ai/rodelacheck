package config

import (
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

type Config struct {
	Profile           string            `yaml:"profile"`
	Checks            []string          `yaml:"checks"`
	Exclude           []string          `yaml:"exclude"`
	FailOn            string            `yaml:"fail_on"`
	Ignore            []string          `yaml:"ignore"`
	SeverityOverrides map[string]string `yaml:"severity_overrides"`
}

func Load(path string) (Config, error) {
	if path == "" {
		return Config{}, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func (c Config) ParsedSeverityOverrides() (map[string]check.Severity, error) {
	if len(c.SeverityOverrides) == 0 {
		return nil, nil
	}
	out := make(map[string]check.Severity, len(c.SeverityOverrides))
	for id, raw := range c.SeverityOverrides {
		severity, err := check.ParseSeverity(raw)
		if err != nil {
			return nil, fmt.Errorf("severity_overrides[%s]: %w", id, err)
		}
		out[id] = severity
	}
	return out, nil
}
