package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

func WriteMarkdown(w io.Writer, report Report) error {
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	if _, err := fmt.Fprintln(w, "# Post-quantum readiness report"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "**Level:** [%d (%s)](%s)\n\n", report.Level, strings.ToUpper(knownLabel(report.Known)), standard.LevelsReference); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "**Standard:** [%s](%s)\n\n", standard.Label(), standard.LevelsReference); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "**Status guide:** [Why an algorithm is or is not post-quantum](%s)\n\n", standardStatusReference(report)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "> Scanner evidence, not a certification. Review the coverage and the evidence before changing production systems."); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Tool: `%s` %s\n", report.Tool, report.Version); err != nil {
		return err
	}
	if report.Root != "" {
		if _, err := fmt.Fprintf(w, "- Target: %s\n", markdownCell(report.Root)); err != nil {
			return err
		}
	}
	if report.Commit != "" {
		if _, err := fmt.Fprintf(w, "- Commit: `%s` %s\n", sanitizeText(shortCommit(report.Commit)), markdownInline(report.CommitSubject)); err != nil {
			return err
		}
	}
	if report.Profile != "" {
		if _, err := fmt.Fprintf(w, "- Profile: `%s`\n", markdownInline(report.Profile)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "- Files scanned: %d of %d listed (%d skipped)\n", report.Coverage.FilesScanned, report.FilesListed, report.Coverage.FilesSkipped); err != nil {
		return err
	}
	if report.Baselined > 0 {
		if _, err := fmt.Fprintf(w, "- Baselined: %d\n", report.Baselined); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "## Findings"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if len(report.Occurrences) == 0 {
		if _, err := fmt.Fprintln(w, "No occurrences in the evaluated artifacts."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "| # | Severity | Status | Algorithm | File | Line | Commit | Condition | Evidence | Confidence |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"); err != nil {
			return err
		}
		for index, occurrence := range report.Occurrences {
			if _, err := fmt.Fprintf(w, "| %d | [%s] | [%s] | %s | %s | %s | %s | %s | %s | %s/%s |\n",
				index+1,
				strings.ToUpper(severityForStatus(occurrence.Status)),
				strings.ToUpper(string(occurrence.Status)),
				markdownCell(occurrence.AlgorithmName),
				markdownCell(occurrencePath(occurrence)),
				markdownCell(occurrenceLine(occurrence)),
				markdownCell(shortCommit(occurrence.Commit)),
				markdownTextCell(statusExplanation(occurrence.Status, occurrence.Family)),
				markdownCell(occurrence.Evidence),
				occurrence.Confidence,
				occurrence.EvidenceKind,
			); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "## Brief"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "### Summary"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| Status | Occurrences |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | --- |"); err != nil {
		return err
	}
	for _, status := range orderedStatuses(report.ByStatus) {
		if _, err := fmt.Fprintf(w, "| [%s] | %d |\n", strings.ToUpper(status), report.ByStatus[status]); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "### Inventory"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if len(report.Inventory) == 0 {
		if _, err := fmt.Fprintln(w, "No algorithms found in the evaluated artifacts."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "| Algorithm | Family | Status | Occurrences |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "| --- | --- | --- | --- |"); err != nil {
			return err
		}
		counts := occurrenceCounts(report)
		for _, algorithmInfo := range orderedInventory(report.Inventory) {
			if _, err := fmt.Fprintf(w, "| `%s` | %s | [%s] | %d |\n", algorithmInfo.ID, algorithmInfo.Family, strings.ToUpper(string(algorithmInfo.Status)), counts[algorithmInfo.ID]); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "### Coverage"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Evaluated kinds: %s\n", strings.Join(report.Coverage.Kinds, ", ")); err != nil {
		return err
	}
	for _, reason := range report.Coverage.NotEvaluated {
		if _, err := fmt.Fprintf(w, "- Not evaluated: %s\n", markdownInline(reason)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if len(report.Warnings) > 0 {
		if _, err := fmt.Fprintln(w, "### Scan warnings"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, warning := range report.Warnings {
			if _, err := fmt.Fprintf(w, "- %s\n", markdownInline(warning)); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	if len(report.Errors) > 0 {
		if _, err := fmt.Fprintln(w, "### Scan errors"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, message := range report.Errors {
			if _, err := fmt.Fprintf(w, "- %s\n", markdownInline(message)); err != nil {
				return err
			}
		}
	}
	return nil
}

func occurrenceLocation(occurrence algorithm.Occurrence) string {
	if occurrence.Path == "" {
		return "-"
	}
	if occurrence.Line == 0 {
		return occurrence.Path
	}
	if occurrence.Column == 0 {
		return fmt.Sprintf("%s:%d", occurrence.Path, occurrence.Line)
	}
	return fmt.Sprintf("%s:%d:%d", occurrence.Path, occurrence.Line, occurrence.Column)
}

func markdownInline(value string) string {
	value = sanitizeText(value)
	value = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(value)
	value = strings.ReplaceAll(value, "`", "'")
	value = strings.ReplaceAll(value, "[", "\\[")
	value = strings.ReplaceAll(value, "]", "\\]")
	return value
}

func markdownTextCell(value string) string {
	value = sanitizeText(value)
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	return value
}

func markdownCell(value string) string {
	if value == "" {
		return "-"
	}
	value = sanitizeText(value)
	value = strings.ReplaceAll(value, "`", "'")
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	return "`" + value + "`"
}
