package report

import (
	"encoding/json"
	"io"
	"sort"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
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
	inventory := append([]algorithm.Algorithm(nil), report.Inventory...)
	sort.Slice(inventory, func(i, j int) bool { return inventory[i].ID < inventory[j].ID })
	ruleIndex := make(map[string]int, len(inventory))
	rules := make([]sarifRule, 0, len(inventory))
	for i, algorithmInfo := range inventory {
		ruleIndex[algorithmInfo.ID] = i
		description := algorithmInfo.Name + " (" + string(algorithmInfo.Status) + ")"
		rules = append(rules, sarifRule{
			ID:                   "algorithm." + algorithmInfo.ID,
			Name:                 algorithmInfo.Name,
			ShortDescription:     sarifText{Text: description},
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(algorithmInfo.Status)},
			Properties: map[string]any{
				"algorithm": algorithmInfo.ID,
				"family":    algorithmInfo.Family,
				"status":    algorithmInfo.Status,
			},
		})
	}
	results := make([]sarifResult, 0, len(report.Occurrences))
	for _, occurrence := range report.Occurrences {
		result := sarifResult{
			RuleID:  "algorithm." + occurrence.AlgorithmID,
			Level:   sarifLevel(occurrence.Status),
			Message: sarifText{Text: occurrence.AlgorithmName + ": " + occurrence.Message},
			Properties: map[string]any{
				"algorithm":      occurrence.AlgorithmID,
				"family":         occurrence.Family,
				"status":         occurrence.Status,
				"confidence":     occurrence.Confidence,
				"evidence_kind":  occurrence.EvidenceKind,
				"context":        occurrence.Context,
				"severity":       occurrence.Severity,
				"commit":         occurrence.Commit,
				"commit_subject": occurrence.CommitSubject,
			},
		}
		if occurrence.Path != "" {
			location := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: occurrence.Path},
				},
			}
			if occurrence.Line > 0 {
				region := &sarifRegion{StartLine: occurrence.Line}
				if occurrence.Column > 0 {
					region.StartColumn = occurrence.Column
				}
				location.PhysicalLocation.Region = region
			}
			result.Locations = []sarifLocation{location}
		}
		if _, ok := ruleIndex[occurrence.AlgorithmID]; !ok {
			ruleIndex[occurrence.AlgorithmID] = len(rules)
			rules = append(rules, sarifRule{
				ID:                   "algorithm." + occurrence.AlgorithmID,
				Name:                 occurrence.AlgorithmName,
				ShortDescription:     sarifText{Text: occurrence.AlgorithmName + " (" + string(occurrence.Status) + ")"},
				DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(occurrence.Status)},
				Properties: map[string]any{
					"algorithm": occurrence.AlgorithmID,
					"family":    occurrence.Family,
					"status":    occurrence.Status,
				},
			})
		}
		results = append(results, result)
	}
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "rodelacheck",
			Version:        report.Version,
			InformationURI: "https://github.com/rodela-ai/rodelacheck",
			Rules:          rules,
		}},
		Results: results,
		Properties: map[string]any{
			"standard":           standard.Label(),
			"standard_reference": standard.Reference,
			"levels_reference":   standard.LevelsReference,
			"status_reference":   standard.StatusReference,
			"commit":             report.Commit,
			"commit_subject":     report.CommitSubject,
		},
	}
	return json.NewEncoder(w).Encode(sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}

func sarifLevel(status algorithm.Status) string {
	switch status {
	case algorithm.StatusQuantumBroken, algorithm.StatusClassicallyBroken,
		algorithm.StatusClassical, algorithm.StatusDeprecated:
		return "error"
	case algorithm.StatusWeakened:
		return "warning"
	default:
		return "note"
	}
}
