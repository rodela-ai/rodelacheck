package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/engine"
)

const SchemaVersion = "1"

type Report struct {
	SchemaVersion string           `json:"schema_version"`
	Tool          string           `json:"tool"`
	Version       string           `json:"version"`
	Profile       string           `json:"profile,omitempty"`
	Root          string           `json:"root,omitempty"`
	Findings      []check.Finding  `json:"findings"`
	Summary       Summary          `json:"summary"`
	Errors        []string         `json:"errors,omitempty"`
	Warnings      []string         `json:"warnings,omitempty"`
	Rules         []check.Metadata `json:"-"`
}

type Summary struct {
	FilesListed  int            `json:"files_listed"`
	FilesScanned int            `json:"files_scanned"`
	FilesSkipped int            `json:"files_skipped"`
	Findings     int            `json:"findings"`
	BySeverity   map[string]int `json:"by_severity"`
	Baselined    int            `json:"baselined,omitempty"`
}

func New(result engine.Result, profile, root, toolVersion string) Report {
	findings := result.Findings
	if findings == nil {
		findings = []check.Finding{}
	}
	summary := Summary{
		FilesListed:  result.FilesListed,
		FilesScanned: result.FilesScanned,
		FilesSkipped: result.FilesSkipped,
		Findings:     len(findings),
		BySeverity:   map[string]int{},
	}
	for _, finding := range findings {
		summary.BySeverity[string(finding.Severity)]++
	}
	errors := result.Errors
	if errors == nil {
		errors = []string{}
	}
	warnings := result.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	return Report{
		SchemaVersion: SchemaVersion,
		Tool:          "rodelacheck",
		Version:       toolVersion,
		Profile:       profile,
		Root:          root,
		Findings:      findings,
		Summary:       summary,
		Errors:        errors,
		Warnings:      warnings,
	}
}

func WriteJSON(w io.Writer, report Report) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}

func WriteText(w io.Writer, report Report) error {
	for _, finding := range report.Findings {
		location := finding.Path
		if finding.Line > 0 {
			location = fmt.Sprintf("%s:%d", location, finding.Line)
			if finding.Column > 0 {
				location = fmt.Sprintf("%s:%d", location, finding.Column)
			}
		}
		label := finding.Message
		if finding.Title != "" && finding.Title != finding.Message {
			label = fmt.Sprintf("%s: %s", finding.Title, finding.Message)
		}
		if _, err := fmt.Fprintf(w, "%s: %s [%s] %s\n", location, finding.Severity, finding.CheckID, label); err != nil {
			return err
		}
		if finding.Evidence != "" {
			if _, err := fmt.Fprintf(w, "  evidence: %s\n", finding.Evidence); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintf(w, "\n%d findings in %d files scanned (%d listed, %d skipped)\n",
		report.Summary.Findings, report.Summary.FilesScanned, report.Summary.FilesListed, report.Summary.FilesSkipped); err != nil {
		return err
	}
	severities := make([]string, 0, len(report.Summary.BySeverity))
	for severity := range report.Summary.BySeverity {
		severities = append(severities, severity)
	}
	sort.Strings(severities)
	for _, severity := range severities {
		if _, err := fmt.Fprintf(w, "  %s: %d\n", severity, report.Summary.BySeverity[severity]); err != nil {
			return err
		}
	}
	if report.Summary.Baselined > 0 {
		if _, err := fmt.Fprintf(w, "  baselined: %d\n", report.Summary.Baselined); err != nil {
			return err
		}
	}
	if len(report.Findings) > 0 {
		counts := make(map[string]int, len(report.Findings))
		for _, finding := range report.Findings {
			counts[finding.CheckID]++
		}
		ids := make([]string, 0, len(counts))
		for id := range counts {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool {
			if counts[ids[i]] == counts[ids[j]] {
				return ids[i] < ids[j]
			}
			return counts[ids[i]] > counts[ids[j]]
		})
		if _, err := fmt.Fprintf(w, "\nFindings by check:\n"); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := fmt.Fprintf(w, "  %s: %d\n", id, counts[id]); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "\nRun \"rodelacheck checks explain <id>\" for description and remediation.\n"); err != nil {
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
