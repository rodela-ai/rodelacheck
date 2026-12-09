package report

import (
	"encoding/json"
	"io"
	"sort"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name,omitempty"`
	ShortDescription     sarifText       `json:"shortDescription"`
	FullDescription      *sarifText      `json:"fullDescription,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Help                 *sarifText      `json:"help,omitempty"`
	HelpURI              string          `json:"helpUri,omitempty"`
	Properties           map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

func WriteSARIF(w io.Writer, report Report) error {
	rules := report.Rules
	if len(rules) == 0 {
		seen := map[string]bool{}
		for _, finding := range report.Findings {
			if seen[finding.CheckID] {
				continue
			}
			seen[finding.CheckID] = true
			rules = append(rules, check.Metadata{
				ID:       finding.CheckID,
				Title:    finding.Title,
				Severity: finding.Severity,
			})
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	ruleIndex := make(map[string]int, len(rules))
	sarifRules := make([]sarifRule, 0, len(rules))
	for i, rule := range rules {
		ruleIndex[rule.ID] = i
		item := sarifRule{
			ID:               rule.ID,
			Name:             rule.ID,
			ShortDescription: sarifText{Text: rule.Title},
			DefaultConfiguration: sarifRuleConfig{
				Level: sarifLevel(rule.Severity),
			},
			Properties: map[string]any{
				"severity": rule.Severity,
				"family":   rule.Family,
			},
		}
		if rule.Description != "" {
			item.FullDescription = &sarifText{Text: rule.Description}
		}
		if rule.Remediation != "" {
			item.Help = &sarifText{Text: rule.Remediation}
		}
		if len(rule.References) > 0 {
			item.HelpURI = rule.References[0]
		}
		if len(rule.Tags) > 0 {
			item.Properties["tags"] = rule.Tags
		}
		if len(rule.Profiles) > 0 {
			item.Properties["profiles"] = rule.Profiles
		}
		sarifRules = append(sarifRules, item)
	}

	results := make([]sarifResult, 0, len(report.Findings))
	for _, finding := range report.Findings {
		message := finding.Message
		if finding.Evidence != "" {
			message += " (evidence: " + finding.Evidence + ")"
		}
		item := sarifResult{
			RuleID:  finding.CheckID,
			Level:   sarifLevel(finding.Severity),
			Message: sarifText{Text: message},
			Properties: map[string]any{
				"severity":   finding.Severity,
				"confidence": finding.Confidence,
			},
		}
		if finding.Path != "" {
			location := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: finding.Path},
				},
			}
			if finding.Line > 0 {
				region := &sarifRegion{StartLine: finding.Line}
				if finding.Column > 0 {
					region.StartColumn = finding.Column
				}
				location.PhysicalLocation.Region = region
			}
			item.Locations = []sarifLocation{location}
		}
		results = append(results, item)
	}

	log := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:    "rodelacheck",
				Version: report.Version,
				Rules:   sarifRules,
			}},
			Results: results,
		}},
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(log)
}

func sarifLevel(severity check.Severity) string {
	switch severity {
	case check.SeverityCritical, check.SeverityHigh:
		return "error"
	case check.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
