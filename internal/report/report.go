package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/engine"
)

const SchemaVersion = "2"

type Report struct {
	SchemaVersion string                 `json:"schema_version"`
	Tool          string                 `json:"tool"`
	Version       string                 `json:"version"`
	Profile       string                 `json:"profile,omitempty"`
	Root          string                 `json:"root,omitempty"`
	Level         int                    `json:"level"`
	Known         bool                   `json:"known"`
	FilesListed   int                    `json:"files_listed"`
	Inventory     []algorithm.Algorithm  `json:"inventory"`
	Occurrences   []algorithm.Occurrence `json:"occurrences"`
	ByStatus      map[string]int         `json:"by_status"`
	Coverage      algorithm.Coverage     `json:"coverage"`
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
		Level:         result.Verdict.Level,
		Known:         result.Verdict.Known,
		FilesListed:   result.FilesListed,
		Inventory:     inventory,
		Occurrences:   occurrences,
		ByStatus:      byStatus,
		Coverage:      result.Coverage,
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

func WriteText(w io.Writer, report Report) error {
	if _, err := fmt.Fprintf(w, "Post-quantum readiness: level %d (%s)\n", report.Level, knownLabel(report.Known)); err != nil {
		return err
	}
	if report.Profile != "" {
		if _, err := fmt.Fprintf(w, "Profile: %s\n", report.Profile); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Files: %d listed, %d scanned, %d skipped\n", report.FilesListed, report.Coverage.FilesScanned, report.Coverage.FilesSkipped); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Occurrences: %d\n", len(report.Occurrences)); err != nil {
		return err
	}
	if report.Baselined > 0 {
		if _, err := fmt.Fprintf(w, "Baselined: %d\n", report.Baselined); err != nil {
			return err
		}
	}
	statuses := sortedStatuses(report.ByStatus)
	for _, status := range statuses {
		if _, err := fmt.Fprintf(w, "  %s: %d\n", status, report.ByStatus[status]); err != nil {
			return err
		}
	}
	for _, occurrence := range report.Occurrences {
		location := occurrence.Path
		if occurrence.Line > 0 {
			location = fmt.Sprintf("%s:%d", location, occurrence.Line)
			if occurrence.Column > 0 {
				location = fmt.Sprintf("%s:%d", location, occurrence.Column)
			}
		}
		if _, err := fmt.Fprintf(w, "\n%s: %s [%s] %s\n", location, occurrence.Status, occurrence.AlgorithmID, occurrence.Message); err != nil {
			return err
		}
		if occurrence.Evidence != "" {
			if _, err := fmt.Fprintf(w, "  evidence: %s\n", occurrence.Evidence); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "  confidence: %s (%s)\n", occurrence.Confidence, occurrence.EvidenceKind); err != nil {
			return err
		}
	}
	if len(report.Coverage.Kinds) > 0 {
		if _, err := fmt.Fprintf(w, "\nEvaluated kinds: %v\n", report.Coverage.Kinds); err != nil {
			return err
		}
	}
	for _, reason := range report.Coverage.NotEvaluated {
		if _, err := fmt.Fprintf(w, "Not evaluated: %s\n", reason); err != nil {
			return err
		}
	}
	for _, message := range report.Errors {
		if _, err := fmt.Fprintf(w, "error: %s\n", message); err != nil {
			return err
		}
	}
	for _, message := range report.Warnings {
		if _, err := fmt.Fprintf(w, "warning: %s\n", message); err != nil {
			return err
		}
	}
	return nil
}

func knownLabel(known bool) string {
	if known {
		return "evaluated"
	}
	return "unknown"
}

func sortedStatuses(byStatus map[string]int) []string {
	statuses := make([]string, 0, len(byStatus))
	for status := range byStatus {
		statuses = append(statuses, status)
	}
	sort.Strings(statuses)
	return statuses
}
