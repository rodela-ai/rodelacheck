package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

type TextOptions struct {
	Color bool
}

func WriteText(w io.Writer, report Report) error {
	return WriteTextOptions(w, report, TextOptions{})
}

func WriteTextOptions(w io.Writer, report Report, options TextOptions) error {
	p := textPalette{enabled: options.Color}
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	root := report.Root
	if root == "" {
		root = "."
	}

	if _, err := fmt.Fprintf(w, "%s  %s\n", p.bold("RODELA CHECK"), report.Version); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "%s\n", p.bold("Post-quantum readiness report")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Target      %s\n", sanitizeText(root)); err != nil {
		return err
	}
	if report.Profile != "" {
		if _, err := fmt.Fprintf(w, "Profile     %s\n", sanitizeText(report.Profile)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Standard    %s\n", standard.Label()); err != nil {
		return err
	}
	reference := standard.LevelsReference
	if reference == "" {
		reference = standard.Reference
	}
	if _, err := fmt.Fprintf(w, "Reference   %s\n", reference); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	levelText := fmt.Sprintf(" LEVEL %d  %s ", report.Level, strings.ToUpper(knownLabel(report.Known)))
	if _, err := fmt.Fprintln(w, p.level(levelText)); err != nil {
		return err
	}

	if err := textSummary(w, p, report); err != nil {
		return err
	}
	if err := textInventory(w, p, report); err != nil {
		return err
	}
	if err := textFindings(w, p, report); err != nil {
		return err
	}
	if err := textCoverage(w, p, report); err != nil {
		return err
	}
	if err := textMessages(w, p, report); err != nil {
		return err
	}
	return nil
}

func textSummary(w io.Writer, p textPalette, report Report) error {
	if _, err := fmt.Fprintf(w, "\n%s\n", p.bold("Summary")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  Files        %d listed, %d scanned, %d skipped\n", report.FilesListed, report.Coverage.FilesScanned, report.Coverage.FilesSkipped); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  Occurrences  %d\n", len(report.Occurrences)); err != nil {
		return err
	}
	if report.Baselined > 0 {
		if _, err := fmt.Fprintf(w, "  Baselined    %d\n", report.Baselined); err != nil {
			return err
		}
	}
	if len(report.ByStatus) == 0 {
		if _, err := fmt.Fprintln(w, "  Statuses     none"); err != nil {
			return err
		}
		return nil
	}
	if _, err := fmt.Fprintln(w, "  Statuses"); err != nil {
		return err
	}
	for _, status := range orderedStatuses(report.ByStatus) {
		if _, err := fmt.Fprintf(w, "    %-22s %d\n", p.status(status, status), report.ByStatus[status]); err != nil {
			return err
		}
	}
	return nil
}

func textInventory(w io.Writer, p textPalette, report Report) error {
	if _, err := fmt.Fprintf(w, "\n%s\n", p.bold("Inventory")); err != nil {
		return err
	}
	if len(report.Inventory) == 0 {
		if _, err := fmt.Fprintln(w, "  No algorithms found in the evaluated artifacts."); err != nil {
			return err
		}
		return nil
	}
	counts := occurrenceCounts(report)
	if _, err := fmt.Fprintf(w, "  %-20s %-14s %-12s %s\n", "STATUS", "FAMILY", "ALGORITHM", "COUNT"); err != nil {
		return err
	}
	for _, algorithmInfo := range orderedInventory(report.Inventory) {
		if _, err := fmt.Fprintf(w, "  %s %-14s %-12s %d\n",
			p.status(string(algorithmInfo.Status), fmt.Sprintf("%-20s", sanitizeText(string(algorithmInfo.Status)))),
			sanitizeText(string(algorithmInfo.Family)),
			sanitizeText(algorithmInfo.ID),
			counts[algorithmInfo.ID],
		); err != nil {
			return err
		}
	}
	return nil
}

func textFindings(w io.Writer, p textPalette, report Report) error {
	if _, err := fmt.Fprintf(w, "\n%s\n", p.bold("Findings")); err != nil {
		return err
	}
	if len(report.Occurrences) == 0 {
		if _, err := fmt.Fprintln(w, "  No occurrences in the evaluated artifacts."); err != nil {
			return err
		}
		return nil
	}
	groups := occurrenceGroups(report)
	for _, algorithmInfo := range orderedInventory(report.Inventory) {
		occurrences := groups[algorithmInfo.ID]
		if len(occurrences) == 0 {
			continue
		}
		if _, err := fmt.Fprintf(w, "\n  %s  %s\n",
			p.status(string(algorithmInfo.Status), strings.ToUpper(sanitizeText(string(algorithmInfo.Status)))),
			p.bold(sanitizeText(algorithmInfo.Name)),
		); err != nil {
			return err
		}
		for _, occurrence := range occurrences {
			if _, err := fmt.Fprintf(w, "    %s  %s/%s\n", sanitizeText(occurrenceLocation(occurrence)), occurrence.Confidence, occurrence.EvidenceKind); err != nil {
				return err
			}
			if occurrence.Evidence != "" {
				if _, err := fmt.Fprintf(w, "      %s\n", singleLine(occurrence.Evidence)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func textCoverage(w io.Writer, p textPalette, report Report) error {
	if _, err := fmt.Fprintf(w, "\n%s\n", p.bold("Coverage")); err != nil {
		return err
	}
	if len(report.Coverage.Kinds) == 0 {
		if _, err := fmt.Fprintln(w, "  Evaluated kinds: none"); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(w, "  Evaluated kinds: %s\n", strings.Join(report.Coverage.Kinds, ", ")); err != nil {
		return err
	}
	for _, reason := range report.Coverage.NotEvaluated {
		if _, err := fmt.Fprintf(w, "  Not evaluated: %s\n", sanitizeText(reason)); err != nil {
			return err
		}
	}
	return nil
}

func textMessages(w io.Writer, p textPalette, report Report) error {
	if len(report.Warnings) > 0 {
		if _, err := fmt.Fprintf(w, "\n%s\n", p.bold("Warnings")); err != nil {
			return err
		}
		for _, message := range report.Warnings {
			if _, err := fmt.Fprintf(w, "  %s\n", sanitizeText(message)); err != nil {
				return err
			}
		}
	}
	if len(report.Errors) > 0 {
		if _, err := fmt.Fprintf(w, "\n%s\n", p.bold("Errors")); err != nil {
			return err
		}
		for _, message := range report.Errors {
			if _, err := fmt.Fprintf(w, "  %s\n", sanitizeText(message)); err != nil {
				return err
			}
		}
	}
	return nil
}

type textPalette struct {
	enabled bool
}

func (p textPalette) paint(code, value string) string {
	if !p.enabled || value == "" {
		return value
	}
	return code + value + "\x1b[0m"
}

func (p textPalette) bold(value string) string {
	return p.paint("\x1b[1m", value)
}

func (p textPalette) status(status string, value string) string {
	return p.paint(statusANSI(status), value)
}

func (p textPalette) level(value string) string {
	code := "\x1b[1;33m"
	if strings.Contains(value, "LEVEL 0") {
		code = "\x1b[1;37;41m"
	} else if strings.Contains(value, "LEVEL 1") {
		code = "\x1b[1;30;43m"
	} else if strings.Contains(value, "LEVEL 2") {
		code = "\x1b[1;30;46m"
	} else if strings.Contains(value, "LEVEL 3") {
		code = "\x1b[1;37;42m"
	}
	return p.paint(code, value)
}

func statusANSI(status string) string {
	switch algorithm.Status(status) {
	case algorithm.StatusQuantumBroken, algorithm.StatusClassicallyBroken:
		return "\x1b[1;31m"
	case algorithm.StatusClassical, algorithm.StatusDeprecated:
		return "\x1b[1;33m"
	case algorithm.StatusWeakened, algorithm.StatusCandidate, algorithm.StatusUnknown:
		return "\x1b[1;35m"
	case algorithm.StatusHybrid:
		return "\x1b[1;36m"
	case algorithm.StatusPQC, algorithm.StatusAcceptable:
		return "\x1b[1;32m"
	default:
		return "\x1b[1m"
	}
}

func orderedStatuses(byStatus map[string]int) []string {
	statuses := make([]string, 0, len(byStatus))
	for status := range byStatus {
		statuses = append(statuses, status)
	}
	sort.Slice(statuses, func(i, j int) bool {
		left := statusPriority(statuses[i])
		right := statusPriority(statuses[j])
		if left != right {
			return left < right
		}
		return statuses[i] < statuses[j]
	})
	return statuses
}

func statusPriority(status string) int {
	switch algorithm.Status(status) {
	case algorithm.StatusQuantumBroken:
		return 0
	case algorithm.StatusClassicallyBroken:
		return 1
	case algorithm.StatusClassical:
		return 2
	case algorithm.StatusDeprecated:
		return 3
	case algorithm.StatusWeakened:
		return 4
	case algorithm.StatusCandidate:
		return 5
	case algorithm.StatusUnknown:
		return 6
	case algorithm.StatusHybrid:
		return 7
	case algorithm.StatusPQC:
		return 8
	case algorithm.StatusAcceptable:
		return 9
	default:
		return 10
	}
}

func orderedInventory(inventory []algorithm.Algorithm) []algorithm.Algorithm {
	ordered := append([]algorithm.Algorithm(nil), inventory...)
	sort.SliceStable(ordered, func(i, j int) bool {
		left := ordered[i].Status.RiskRank()
		right := ordered[j].Status.RiskRank()
		if left != right {
			return left > right
		}
		return ordered[i].ID < ordered[j].ID
	})
	return ordered
}

func occurrenceCounts(report Report) map[string]int {
	counts := make(map[string]int)
	for _, occurrence := range report.Occurrences {
		counts[occurrence.AlgorithmID]++
	}
	return counts
}

func occurrenceGroups(report Report) map[string][]algorithm.Occurrence {
	groups := make(map[string][]algorithm.Occurrence)
	for _, occurrence := range report.Occurrences {
		groups[occurrence.AlgorithmID] = append(groups[occurrence.AlgorithmID], occurrence)
	}
	return groups
}

func singleLine(value string) string {
	value = sanitizeText(value)
	return strings.Join(strings.Fields(value), " ")
}
