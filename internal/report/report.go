package report

import (
	"encoding/json"
	"io"
	"sort"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/engine"
)

const SchemaVersion = "3"

type Report struct {
	SchemaVersion string                 `json:"schema_version"`
	Tool          string                 `json:"tool"`
	Version       string                 `json:"version"`
	Profile       string                 `json:"profile,omitempty"`
	Root          string                 `json:"root,omitempty"`
	Standard      Standard               `json:"standard"`
	Level         int                    `json:"level"`
	Known         bool                   `json:"known"`
	FilesListed   int                    `json:"files_listed"`
	Inventory     []algorithm.Algorithm  `json:"inventory"`
	Occurrences   []algorithm.Occurrence `json:"occurrences"`
	ByStatus      map[string]int         `json:"by_status"`
	Coverage      algorithm.Coverage     `json:"coverage"`
	Commit        string                 `json:"commit,omitempty"`
	CommitSubject string                 `json:"commit_subject,omitempty"`
	Baselined     int                    `json:"baselined,omitempty"`
	Errors        []string               `json:"errors,omitempty"`
	Warnings      []string               `json:"warnings,omitempty"`
}

func New(result engine.Result, profile, root, toolVersion string) Report {
	occurrences := result.Occurrences
	if occurrences == nil {
		occurrences = []algorithm.Occurrence{}
	}
	byID := make(map[string]algorithm.Algorithm)
	for _, occurrence := range occurrences {
		if _, exists := byID[occurrence.AlgorithmID]; exists {
			continue
		}
		byID[occurrence.AlgorithmID] = algorithm.Algorithm{
			ID:         occurrence.AlgorithmID,
			Name:       occurrence.AlgorithmName,
			Family:     occurrence.Family,
			Status:     occurrence.Status,
			Standards:  []string{occurrence.Standard},
			References: append([]string(nil), occurrence.References...),
		}
	}
	inventory := make([]algorithm.Algorithm, 0, len(byID))
	for _, algorithmInfo := range byID {
		if len(algorithmInfo.Standards) == 1 && algorithmInfo.Standards[0] == "" {
			algorithmInfo.Standards = nil
		}
		inventory = append(inventory, algorithmInfo)
	}
	sort.Slice(inventory, func(i, j int) bool { return inventory[i].ID < inventory[j].ID })
	byStatus := make(map[string]int)
	for _, occurrence := range occurrences {
		byStatus[string(occurrence.Status)]++
	}
	return Report{
		SchemaVersion: SchemaVersion,
		Tool:          "rodelacheck",
		Version:       toolVersion,
		Profile:       profile,
		Root:          root,
		Standard:      DefaultStandard(),
		Level:         result.Verdict.Level,
		Known:         result.Verdict.Known,
		FilesListed:   result.FilesListed,
		Inventory:     inventory,
		Occurrences:   occurrences,
		ByStatus:      byStatus,
		Coverage:      result.Coverage,
		Commit:        result.Commit,
		CommitSubject: result.CommitSubject,
		Errors:        result.Errors,
		Warnings:      result.Warnings,
	}
}

func WriteJSON(w io.Writer, report Report) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}

func knownLabel(known bool) string {
	if known {
		return "evaluated"
	}
	return "unknown"
}
