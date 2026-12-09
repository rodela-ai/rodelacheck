package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

// WriteMarkdown writes a human-readable report grouped by check. It is meant
// for a team triage document, not for machine ingestion.
func WriteMarkdown(w io.Writer, report Report) error {
	if _, err := fmt.Fprintln(w, "# Post-quantum readiness report"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Tool: `%s` %s\n", report.Tool, report.Version); err != nil {
		return err
	}
	if report.Profile != "" {
		if _, err := fmt.Fprintf(w, "- Profile: `%s`\n", report.Profile); err != nil {
			return err
		}
	}
	if report.Root != "" {
		if _, err := fmt.Fprintf(w, "- Root: `%s`\n", report.Root); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "- Files scanned: %d of %d listed (%d skipped)\n", report.Summary.FilesScanned, report.Summary.FilesListed, report.Summary.FilesSkipped); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Findings: %d\n\n", report.Summary.Findings); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "> Scanner evidence, not a certification. Review each item before changing production systems."); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "## Severity summary"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| Severity | Findings |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | --- |"); err != nil {
		return err
	}
	severities := make([]string, 0, len(report.Summary.BySeverity))
	for severity := range report.Summary.BySeverity {
		severities = append(severities, severity)
	}
	sort.Strings(severities)
	for _, severity := range severities {
		if _, err := fmt.Fprintf(w, "| %s | %d |\n", severity, report.Summary.BySeverity[severity]); err != nil {
			return err
		}
	}
	if report.Summary.Baselined > 0 {
		if _, err := fmt.Fprintf(w, "\nBaselined findings: %d\n", report.Summary.Baselined); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	rules := make(map[string]check.Metadata, len(report.Rules))
	for _, rule := range report.Rules {
		rules[rule.ID] = rule
	}
	groups := make(map[string][]check.Finding)
	for _, finding := range report.Findings {
		groups[finding.CheckID] = append(groups[finding.CheckID], finding)
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		left, right := groups[ids[i]], groups[ids[j]]
		leftSeverity := left[0].Severity
		rightSeverity := right[0].Severity
		if leftSeverity.Rank() != rightSeverity.Rank() {
			return leftSeverity.Rank() > rightSeverity.Rank()
		}
		if len(left) != len(right) {
			return len(left) > len(right)
		}
		return ids[i] < ids[j]
	})

	if len(ids) == 0 {
		if _, err := fmt.Fprintln(w, "No findings."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "## Findings by check"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "| Check | Severity | Findings |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "| --- | --- | --- |"); err != nil {
			return err
		}
		for _, id := range ids {
			group := groups[id]
			if _, err := fmt.Fprintf(w, "| `%s` | %s | %d |\n", id, group[0].Severity, len(group)); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	for _, id := range ids {
		group := groups[id]
		rule, hasRule := rules[id]
		title := rule.Title
		if title == "" {
			title = group[0].Title
		}
		severity := group[0].Severity
		if severity == "" {
			severity = rule.Severity
		}
		if _, err := fmt.Fprintf(w, "## `%s` (%s)\n\n", id, severity); err != nil {
			return err
		}
		if title != "" {
			if _, err := fmt.Fprintf(w, "**%s**\n\n", title); err != nil {
				return err
			}
		}
		if hasRule && rule.Description != "" {
			if _, err := fmt.Fprintf(w, "%s\n\n", rule.Description); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w, "| Location | Evidence | Message | Confidence |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "| --- | --- | --- | --- |"); err != nil {
			return err
		}
		for _, finding := range group {
			if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s |\n",
				markdownCell(location(finding)),
				markdownCell(finding.Evidence),
				markdownCell(finding.Message),
				finding.Confidence,
			); err != nil {
				return err
			}
		}
		if hasRule && rule.Remediation != "" {
			if _, err := fmt.Fprintf(w, "\n**Remediation:** %s\n", rule.Remediation); err != nil {
				return err
			}
		}
		if hasRule && len(rule.References) > 0 {
			if _, err := fmt.Fprintln(w, "\n**References:**"); err != nil {
				return err
			}
			for _, reference := range rule.References {
				if _, err := fmt.Fprintf(w, "- %s\n", reference); err != nil {
					return err
				}
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	if len(report.Warnings) > 0 {
		if _, err := fmt.Fprintln(w, "## Scan warnings"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, warning := range report.Warnings {
			if _, err := fmt.Fprintf(w, "- %s\n", warning); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	if len(report.Errors) > 0 {
		if _, err := fmt.Fprintln(w, "## Scan errors"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, message := range report.Errors {
			if _, err := fmt.Fprintf(w, "- %s\n", message); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	return nil
}

func location(finding check.Finding) string {
	if finding.Path == "" {
		return "-"
	}
	if finding.Line == 0 {
		return finding.Path
	}
	if finding.Column == 0 {
		return fmt.Sprintf("%s:%d", finding.Path, finding.Line)
	}
	return fmt.Sprintf("%s:%d:%d", finding.Path, finding.Line, finding.Column)
}

func markdownCell(value string) string {
	if value == "" {
		return "-"
	}
	value = strings.ReplaceAll(value, "`", "'")
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	return "`" + value + "`"
}
