package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

const textRuleWidth = 80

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

	rule := textRule()
	if _, err := fmt.Fprintln(w, rule); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "| %s  %s\n", p.bold("RODELA CHECK"), report.Version); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "| %s\n", p.bold("POST-QUANTUM READINESS REPORT")); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, rule); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %s %s\n", p.label(padRight("[TARGET]", 14)), sanitizeText(root)); err != nil {
		return err
	}
	if report.Profile != "" {
		if _, err := fmt.Fprintf(w, "  %s %s\n", p.label(padRight("[PROFILE]", 14)), sanitizeText(report.Profile)); err != nil {
			return err
		}
	}
	if report.Commit != "" {
		if _, err := fmt.Fprintf(w, "  %s %s %s\n", p.label(padRight("[COMMIT]", 14)), sanitizeText(shortCommit(report.Commit)), sanitizeText(report.CommitSubject)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "  %s %s\n", p.label(padRight("[STANDARD]", 14)), standard.Label()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %s\n      %s\n", p.label("[LEVEL GUIDE]"), p.url(standard.LevelsReference)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %s\n      %s\n", p.label("[STATUS GUIDE]"), p.url(standard.StatusReference)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, rule); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %s\n", p.level(fmt.Sprintf("[ LEVEL %d ]  [ %s ]", report.Level, strings.ToUpper(knownLabel(report.Known))))); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, rule); err != nil {
		return err
	}

	if err := textFindings(w, p, report); err != nil {
		return err
	}
	if err := textBrief(w, p, report); err != nil {
		return err
	}
	return nil
}

func textRule() string {
	return "+" + strings.Repeat("-", textRuleWidth-1)
}

func textSection(w io.Writer, p textPalette, title string) error {
	_, err := fmt.Fprintf(w, "\n%s\n%s\n", p.bold("[ "+strings.ToUpper(title)+" ]"), textRule())
	return err
}

func textSummary(w io.Writer, p textPalette, report Report) error {
	if err := textSection(w, p, "summary"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %s %d listed, %d scanned, %d skipped\n", p.label(padRight("[FILES]", 14)), report.FilesListed, report.Coverage.FilesScanned, report.Coverage.FilesSkipped); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  %s %d\n", p.label(padRight("[OCCURRENCES]", 14)), len(report.Occurrences)); err != nil {
		return err
	}
	if report.Baselined > 0 {
		if _, err := fmt.Fprintf(w, "  %s %d hidden by baseline\n", p.label(padRight("[BASELINED]", 14)), report.Baselined); err != nil {
			return err
		}
	}
	if len(report.ByStatus) == 0 {
		if _, err := fmt.Fprintf(w, "  %s none\n", p.label(padRight("[STATUSES]", 14))); err != nil {
			return err
		}
		return nil
	}
	if _, err := fmt.Fprintf(w, "  %s\n", p.label("[STATUSES]")); err != nil {
		return err
	}
	for _, status := range orderedStatuses(report.ByStatus) {
		label := textStatusTag(status, 24)
		if _, err := fmt.Fprintf(w, "    %s %d\n", p.status(status, label), report.ByStatus[status]); err != nil {
			return err
		}
	}
	return nil
}

func textInventory(w io.Writer, p textPalette, report Report) error {
	if err := textSection(w, p, "inventory"); err != nil {
		return err
	}
	if len(report.Inventory) == 0 {
		_, err := fmt.Fprintln(w, "  No algorithms found in the evaluated artifacts.")
		return err
	}
	counts := occurrenceCounts(report)
	if _, err := fmt.Fprintln(w, "  +------------------------+----------------+----------------------+-------+"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  | %-22s | %-14s | %-20s | %5s |\n", "STATUS", "FAMILY", "ALGORITHM", "COUNT"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "  +------------------------+----------------+----------------------+-------+"); err != nil {
		return err
	}
	for _, algorithmInfo := range orderedInventory(report.Inventory) {
		status := textStatusTag(string(algorithmInfo.Status), 22)
		if _, err := fmt.Fprintf(w, "  | %s | %-14s | %-20s | %5d |\n",
			p.status(string(algorithmInfo.Status), status),
			sanitizeText(string(algorithmInfo.Family)),
			sanitizeText(algorithmInfo.ID),
			counts[algorithmInfo.ID],
		); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w, "  +------------------------+----------------+----------------------+-------+")
	return err
}

func textFindings(w io.Writer, p textPalette, report Report) error {
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if len(report.Occurrences) == 0 {
		_, err := fmt.Fprintln(w, "  No occurrences in the evaluated artifacts.")
		return err
	}
	for index, occurrence := range report.Occurrences {
		severity := severityForStatus(occurrence.Status)
		status := textStatusTag(string(occurrence.Status), 20)
		if _, err := fmt.Fprintf(w, "  [%d] %s  %s  %s\n",
			index+1,
			p.status(string(occurrence.Status), status),
			p.severity(severity, "["+strings.ToUpper(severity)+"]"),
			p.bold(sanitizeText(occurrence.AlgorithmName)),
		); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "      %s %s\n", p.label("FILE"), sanitizeText(occurrencePath(occurrence))); err != nil {
			return err
		}
		line := fmt.Sprintf("      %s %s  %s/%s", p.label("LINE"), sanitizeText(occurrenceLine(occurrence)), occurrence.Confidence, occurrence.EvidenceKind)
		if occurrence.Commit != "" {
			line += fmt.Sprintf("  %s %s", p.label("COMMIT"), sanitizeText(shortCommit(occurrence.Commit)))
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "      %s %s\n", p.label("CONDITION"), statusExplanation(occurrence.Status, occurrence.Family)); err != nil {
			return err
		}
		if occurrence.Evidence != "" {
			if _, err := fmt.Fprintf(w, "      %s %s\n", p.label("EVIDENCE"), singleLine(occurrence.Evidence)); err != nil {
				return err
			}
		}
	}
	return nil
}

func textBrief(w io.Writer, p textPalette, report Report) error {
	if err := textSection(w, p, "brief"); err != nil {
		return err
	}
	if err := textSummary(w, p, report); err != nil {
		return err
	}
	if err := textInventory(w, p, report); err != nil {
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

func textCoverage(w io.Writer, p textPalette, report Report) error {
	if err := textSection(w, p, "coverage"); err != nil {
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
		if _, err := fmt.Fprintf(w, "  %s %s\n", p.label("[NOT EVALUATED]"), sanitizeText(reason)); err != nil {
			return err
		}
	}
	return nil
}

func textMessages(w io.Writer, p textPalette, report Report) error {
	if len(report.Warnings) > 0 {
		if err := textSection(w, p, "warnings"); err != nil {
			return err
		}
		for _, message := range report.Warnings {
			if _, err := fmt.Fprintf(w, "  [WARNING] %s\n", sanitizeText(message)); err != nil {
				return err
			}
		}
	}
	if len(report.Errors) > 0 {
		if err := textSection(w, p, "errors"); err != nil {
			return err
		}
		for _, message := range report.Errors {
			if _, err := fmt.Fprintf(w, "  [ERROR] %s\n", sanitizeText(message)); err != nil {
				return err
			}
		}
	}
	return nil
}

func severityForStatus(status algorithm.Status) string {
	switch status {
	case algorithm.StatusQuantumBroken, algorithm.StatusClassicallyBroken:
		return "critical"
	case algorithm.StatusClassical, algorithm.StatusDeprecated, algorithm.StatusWeakened:
		return "high"
	case algorithm.StatusHybrid, algorithm.StatusUnknown:
		return "medium"
	case algorithm.StatusCandidate:
		return "low"
	case algorithm.StatusPQC, algorithm.StatusAcceptable:
		return "info"
	default:
		return "unknown"
	}
}

func textStatusTag(status string, width int) string {
	label := "[" + strings.ToUpper(status) + "]"
	return padRight(label, width)
}

func occurrencePath(occurrence algorithm.Occurrence) string {
	if occurrence.Path == "" {
		return "-"
	}
	return occurrence.Path
}

func occurrenceLine(occurrence algorithm.Occurrence) string {
	if occurrence.Line == 0 {
		return "-"
	}
	if occurrence.Column == 0 {
		return fmt.Sprintf("%d", occurrence.Line)
	}
	return fmt.Sprintf("%d:%d", occurrence.Line, occurrence.Column)
}

func shortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}

func padRight(value string, width int) string {
	if len(value) >= width {
		return value
	}
	return value + strings.Repeat(" ", width-len(value))
}

func statusExplanation(status algorithm.Status, family algorithm.Family) string {
	switch status {
	case algorithm.StatusPQC:
		return "Post-quantum algorithm. It counts only when it is actually used for the relevant operation."
	case algorithm.StatusHybrid:
		return "Classical plus post-quantum. It is transitional, not pure post-quantum."
	case algorithm.StatusClassical:
		if family == algorithm.FamilyProtocol {
			return "Classical protocol version. A version number does not by itself negotiate post-quantum key exchange or signatures."
		}
		return "Classical public-key algorithm. Shor's algorithm breaks its underlying problem on a large quantum computer."
	case algorithm.StatusQuantumBroken:
		return "Quantum-broken public-key algorithm. It depends on factoring or discrete logarithms and is expected to fall to Shor."
	case algorithm.StatusClassicallyBroken:
		return "Broken by classical cryptanalysis. It is not post-quantum either."
	case algorithm.StatusDeprecated:
		if family == algorithm.FamilyProtocol {
			return "Deprecated protocol version. It has no quantum resistance and should not be used."
		}
		return "Deprecated mechanism. It has no quantum resistance and should not be used."
	case algorithm.StatusWeakened:
		return "Weakened parameters. It offers less security than the normal construction and is not sufficient for post-quantum readiness."
	case algorithm.StatusAcceptable:
		if family == algorithm.FamilyProtocol {
			return "Acceptable protocol version for its own role, but it does not by itself provide post-quantum key establishment or signatures."
		}
		return "Acceptable primitive for its own role, but it does not by itself provide post-quantum key establishment or signatures."
	case algorithm.StatusCandidate:
		return "Candidate post-quantum algorithm. It does not raise a readiness level until its standard is final."
	case algorithm.StatusUnknown:
		return "No sufficient evidence. Unknown is not the same as clean."
	default:
		return "The catalog does not define this status."
	}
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

func (p textPalette) label(value string) string {
	return p.paint("\x1b[1;36m", value)
}

func (p textPalette) url(value string) string {
	return p.paint("\x1b[4;34m", value)
}

func (p textPalette) status(status string, value string) string {
	return p.paint(statusANSI(status), value)
}

func (p textPalette) severity(severity, value string) string {
	code := "\x1b[1;37m"
	switch severity {
	case "critical":
		code = "\x1b[1;37;41m"
	case "high":
		code = "\x1b[1;31m"
	case "medium":
		code = "\x1b[1;33m"
	case "low":
		code = "\x1b[1;36m"
	case "info":
		code = "\x1b[1;32m"
	}
	return p.paint(code, value)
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
