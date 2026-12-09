package report

import (
	"fmt"
	"io"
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
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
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
		if _, err := fmt.Fprintf(w, "- Target: `%s`\n", markdownCell(report.Root)); err != nil {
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

	if _, err := fmt.Fprintln(w, "## Summary"); err != nil {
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

	groups := occurrenceGroups(report)
	ids := make([]string, 0, len(groups))
	for _, algorithmInfo := range orderedInventory(report.Inventory) {
		if len(groups[algorithmInfo.ID]) > 0 {
			ids = append(ids, algorithmInfo.ID)
		}
	}
	if len(ids) > 0 {
		if _, err := fmt.Fprintln(w, "## Evidence"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, id := range ids {
			group := groups[id]
			var info algorithm.Algorithm
			for _, candidate := range report.Inventory {
				if candidate.ID == id {
					info = candidate
					break
				}
			}
			if _, err := fmt.Fprintf(w, "### [%s] %s (`%s`)\n\n", strings.ToUpper(string(info.Status)), sanitizeText(info.Name), sanitizeText(id)); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "**Why:** %s\n\n", statusExplanation(info.Status, info.Family)); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "**Guide:** [Status semantics](%s)\n\n", standardStatusReference(report)); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w, "| File | Line | Commit | Evidence | Status | Confidence | Evidence kind | Context |"); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- | --- | --- |"); err != nil {
				return err
			}
			for _, occurrence := range group {
				if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
					markdownCell(occurrencePath(occurrence)),
					markdownCell(occurrenceLine(occurrence)),
					markdownCell(shortCommit(occurrence.Commit)),
					markdownCell(occurrence.Evidence),
					strings.ToUpper(string(occurrence.Status)),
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
		if _, err := fmt.Fprintf(w, "- Not evaluated: %s\n", markdownInline(reason)); err != nil {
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
			if _, err := fmt.Fprintf(w, "- %s\n", markdownInline(warning)); err != nil {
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
