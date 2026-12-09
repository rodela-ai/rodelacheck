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
		if _, err := fmt.Fprintf(w, "%s: %s [%s] %s\n", location, finding.Severity, finding.CheckID, finding.Message); err != nil {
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
