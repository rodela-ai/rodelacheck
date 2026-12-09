package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

func WriteMarkdown(w io.Writer, report Report) error {
	if _, err := fmt.Fprintln(w, "# Post-quantum readiness report"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "**Level:** %d (%s)\n\n", report.Level, knownLabel(report.Known)); err != nil {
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
	if report.Profile != "" {
		if _, err := fmt.Fprintf(w, "- Profile: `%s`\n", report.Profile); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "- Files scanned: %d of %d listed (%d skipped)\n", report.Coverage.FilesScanned, report.FilesListed, report.Coverage.FilesSkipped); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Occurrences: %d\n", len(report.Occurrences)); err != nil {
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

	if _, err := fmt.Fprintln(w, "## Status summary"); err != nil {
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
	for _, status := range sortedStatuses(report.ByStatus) {
		if _, err := fmt.Fprintf(w, "| %s | %d |\n", status, report.ByStatus[status]); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(w, "## Inventory"); err != nil {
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
		counts := make(map[string]int)
		for _, occurrence := range report.Occurrences {
			counts[occurrence.AlgorithmID]++
		}
		for _, algorithmInfo := range report.Inventory {
			if _, err := fmt.Fprintf(w, "| `%s` | %s | %s | %d |\n", algorithmInfo.ID, algorithmInfo.Family, algorithmInfo.Status, counts[algorithmInfo.ID]); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	groups := make(map[string][]algorithm.Occurrence)
	for _, occurrence := range report.Occurrences {
		groups[occurrence.AlgorithmID] = append(groups[occurrence.AlgorithmID], occurrence)
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > 0 {
		if _, err := fmt.Fprintln(w, "## Evidence"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, id := range ids {
			group := groups[id]
			if _, err := fmt.Fprintf(w, "### `%s`\n\n", id); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w, "| Location | Evidence | Status | Confidence | Evidence kind | Context |"); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- |"); err != nil {
				return err
			}
			for _, occurrence := range group {
				if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n",
					markdownCell(occurrenceLocation(occurrence)),
					markdownCell(occurrence.Evidence),
					occurrence.Status,
					occurrence.Confidence,
					occurrence.EvidenceKind,
					markdownCell(occurrence.Context),
				); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
	}

	if _, err := fmt.Fprintln(w, "## Coverage"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Evaluated kinds: %s\n", strings.Join(report.Coverage.Kinds, ", ")); err != nil {
		return err
	}
	for _, reason := range report.Coverage.NotEvaluated {
		if _, err := fmt.Fprintf(w, "- Not evaluated: %s\n", reason); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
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
