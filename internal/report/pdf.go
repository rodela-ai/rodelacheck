package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/go-pdf/fpdf"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

func WritePDF(w io.Writer, report Report) error {
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	root := report.Root
	if root == "" {
		root = "."
	}

	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(15, 15, 15)
	pdf.SetAutoPageBreak(true, 18)
	pdf.AliasNbPages("{nb}")
	pdf.SetTitle("Rodela Check report", true)
	pdf.SetAuthor("Rodela.ai", true)
	pdf.SetCreator("rodelacheck", true)
	pdf.SetSubject("Post-quantum readiness report", true)
	pdf.SetCompression(true)
	translate := pdf.UnicodeTranslatorFromDescriptor("")
	safe := func(value string) string { return translate(sanitizeText(value)) }

	pdf.SetFooterFunc(func() {
		pdf.SetY(-14)
		pdf.SetFont("Helvetica", "I", 8)
		pdf.SetTextColor(115, 128, 145)
		pdf.CellFormat(0, 6, translate(fmt.Sprintf("rodelacheck %s  |  %s  |  page %d of {nb}", report.Version, standard.Label(), pdf.PageNo())), "", 0, "C", false, 0, "")
	})

	pdf.AddPage()
	pdfHeader(pdf, report, root, safe)
	pdfFindings(pdf, report, safe)
	pdfBrief(pdf, report, safe)
	return pdf.Output(w)
}

func pdfHeader(pdf *fpdf.Fpdf, report Report, root string, translate func(string) string) {
	pdf.SetFillColor(18, 32, 54)
	pdf.Rect(0, 0, 210, 30, "F")
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetXY(15, 8)
	pdf.CellFormat(120, 8, translate("RODELA CHECK"), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetXY(135, 9)
	pdf.CellFormat(60, 7, translate(report.Version), "", 0, "R", false, 0, "")
	pdf.SetXY(15, 18)
	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(190, 207, 230)
	pdf.CellFormat(0, 6, translate("Post-quantum readiness report"), "", 0, "L", false, 0, "")

	levelColor := pdfLevelColor(report)
	pdf.SetFillColor(levelColor[0], levelColor[1], levelColor[2])
	pdf.Rect(15, 36, 180, 17, "F")
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("Helvetica", "B", 13)
	pdf.SetXY(20, 40)
	pdf.CellFormat(90, 8, translate(fmt.Sprintf("LEVEL %d", report.Level)), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 9)
	pdf.SetXY(120, 41)
	pdf.CellFormat(70, 7, translate(strings.ToUpper(knownLabel(report.Known))), "", 0, "R", false, 0, "")

	pdf.SetTextColor(45, 58, 76)
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetXY(15, 59)
	pdf.CellFormat(32, 5, translate("Target"), "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 5, translate(root), "", 1, "L", false, 0, "")
	if report.Profile != "" {
		pdf.CellFormat(32, 5, translate("Profile"), "", 0, "L", false, 0, "")
		pdf.CellFormat(0, 5, translate(report.Profile), "", 1, "L", false, 0, "")
	}
	if report.Commit != "" {
		pdf.CellFormat(32, 5, translate("Commit"), "", 0, "L", false, 0, "")
		pdf.MultiCell(0, 5, translate(sanitizeText(shortCommit(report.Commit)+" "+report.CommitSubject)), "", "L", false)
	}
	pdf.SetTextColor(25, 75, 150)
	pdf.CellFormat(32, 5, translate("Standard"), "", 0, "L", false, 0, "")
	standardURL := standardReference(report)
	pdf.CellFormat(0, 5, translate(standardLabel(report)), "", 1, "L", false, 0, standardURL)
	pdf.SetTextColor(95, 108, 125)
	pdf.SetFont("Helvetica", "", 8)
	pdf.CellFormat(32, 5, translate("Reference"), "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 5, translate(standardReference(report)), "", 1, "L", false, 0, standardReference(report))
	pdf.SetTextColor(95, 108, 125)
	pdf.CellFormat(32, 5, translate("Status guide"), "", 1, "L", false, 0, "")
	pdf.SetX(15)
	pdf.SetFont("Helvetica", "", 7)
	pdf.CellFormat(0, 4, translate(standardStatusReference(report)), "", 1, "L", false, 0, standardStatusReference(report))
}

func pdfSummary(pdf *fpdf.Fpdf, report Report, translate func(string) string) {
	pdfSection(pdf, "Summary", translate)
	pdfSummaryRow(pdf, "Files", fmt.Sprintf("%d listed, %d scanned, %d skipped", report.FilesListed, report.Coverage.FilesScanned, report.Coverage.FilesSkipped), translate)
	pdfSummaryRow(pdf, "Occurrences", fmt.Sprintf("%d", len(report.Occurrences)), translate)
	if report.Baselined > 0 {
		pdfSummaryRow(pdf, "Baselined", fmt.Sprintf("%d", report.Baselined), translate)
	}
	if len(report.ByStatus) == 0 {
		pdfSummaryRow(pdf, "Statuses", "none", translate)
		return
	}
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(45, 58, 76)
	pdf.CellFormat(40, 5, translate("Statuses"), "", 1, "L", false, 0, "")
	for _, status := range orderedStatuses(report.ByStatus) {
		color := pdfStatusColor(status)
		pdf.SetFillColor(color[0], color[1], color[2])
		pdf.SetTextColor(255, 255, 255)
		pdf.CellFormat(42, 5, translate(status), "", 0, "L", true, 0, "")
		pdf.SetTextColor(45, 58, 76)
		pdf.CellFormat(20, 5, translate(fmt.Sprintf("%d", report.ByStatus[status])), "", 1, "L", false, 0, "")
	}
}

func pdfSummaryRow(pdf *fpdf.Fpdf, label, value string, translate func(string) string) {
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(45, 58, 76)
	pdf.CellFormat(40, 5, translate(label), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 9)
	pdf.CellFormat(0, 5, translate(value), "", 1, "L", false, 0, "")
}

func pdfInventory(pdf *fpdf.Fpdf, report Report, translate func(string) string) {
	pdfSection(pdf, "Inventory", translate)
	if len(report.Inventory) == 0 {
		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(90, 100, 115)
		pdf.MultiCell(0, 5, translate("No algorithms found in the evaluated artifacts."), "", "L", false)
		return
	}
	counts := occurrenceCounts(report)
	pdf.SetFont("Helvetica", "B", 8)
	pdf.SetFillColor(232, 238, 246)
	pdf.SetTextColor(35, 50, 70)
	pdf.CellFormat(68, 6, translate("Algorithm"), "", 0, "L", true, 0, "")
	pdf.CellFormat(38, 6, translate("Family"), "", 0, "L", true, 0, "")
	pdf.CellFormat(52, 6, translate("Status"), "", 0, "L", true, 0, "")
	pdf.CellFormat(22, 6, translate("Count"), "", 1, "R", true, 0, "")
	for _, algorithmInfo := range orderedInventory(report.Inventory) {
		color := pdfStatusColor(string(algorithmInfo.Status))
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetTextColor(45, 58, 76)
		pdf.CellFormat(68, 6, translate(algorithmInfo.Name+" ("+algorithmInfo.ID+")"), "", 0, "L", false, 0, "")
		pdf.CellFormat(38, 6, translate(string(algorithmInfo.Family)), "", 0, "L", false, 0, "")
		pdf.SetFillColor(color[0], color[1], color[2])
		pdf.SetTextColor(255, 255, 255)
		pdf.CellFormat(52, 6, translate(string(algorithmInfo.Status)), "", 0, "L", true, 0, "")
		pdf.SetTextColor(45, 58, 76)
		pdf.CellFormat(22, 6, translate(fmt.Sprintf("%d", counts[algorithmInfo.ID])), "", 1, "R", false, 0, "")
	}
}

func pdfFindings(pdf *fpdf.Fpdf, report Report, translate func(string) string) {
	pdfSection(pdf, "Findings", translate)
	if len(report.Occurrences) == 0 {
		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(90, 100, 115)
		pdf.MultiCell(0, 5, translate("No occurrences in the evaluated artifacts."), "", "L", false)
		return
	}
	for index, occurrence := range report.Occurrences {
		severity := severityForStatus(occurrence.Status)
		statusColor := pdfStatusColor(string(occurrence.Status))
		severityColor := pdfSeverityColor(severity)
		pdf.SetFont("Helvetica", "B", 9)
		pdf.SetTextColor(35, 50, 70)
		pdf.CellFormat(12, 5, translate(fmt.Sprintf("%d", index+1)), "", 0, "L", false, 0, "")
		pdf.SetTextColor(statusColor[0], statusColor[1], statusColor[2])
		pdf.CellFormat(42, 5, translate("["+strings.ToUpper(string(occurrence.Status))+"]"), "", 0, "L", false, 0, "")
		pdf.SetTextColor(severityColor[0], severityColor[1], severityColor[2])
		pdf.CellFormat(24, 5, translate("["+strings.ToUpper(severity)+"]"), "", 0, "L", false, 0, "")
		pdf.SetTextColor(35, 50, 70)
		pdf.CellFormat(0, 5, translate(occurrence.AlgorithmName), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "B", 8)
		pdf.CellFormat(18, 4, translate("File"), "", 0, "L", false, 0, "")
		pdf.SetFont("Courier", "", 8)
		pdf.MultiCell(0, 4, translate(sanitizeText(occurrencePath(occurrence))), "", "L", false)
		pdf.SetFont("Helvetica", "B", 8)
		pdf.CellFormat(18, 4, translate("Line"), "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 8)
		line := occurrenceLine(occurrence) + "  " + string(occurrence.Confidence) + "/" + string(occurrence.EvidenceKind)
		if occurrence.Commit != "" {
			line += "  commit " + shortCommit(occurrence.Commit)
		}
		pdf.CellFormat(0, 4, translate(sanitizeText(line)), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetTextColor(90, 102, 120)
		pdf.MultiCell(0, 4, translate("Condition: "+statusExplanation(occurrence.Status, occurrence.Family)), "", "L", false)
		if occurrence.Evidence != "" {
			pdf.SetFont("Courier", "", 8)
			pdf.MultiCell(0, 4, translate(singleLine(occurrence.Evidence)), "", "L", false)
		}
		pdf.Ln(2)
	}
}

func pdfBrief(pdf *fpdf.Fpdf, report Report, translate func(string) string) {
	pdfSection(pdf, "Brief", translate)
	pdfSummary(pdf, report, translate)
	pdfInventory(pdf, report, translate)
	pdfCoverage(pdf, report, translate)
	pdfMessages(pdf, report, translate)
}

func pdfSeverityColor(severity string) [3]int {
	switch severity {
	case "critical":
		return [3]int{150, 20, 25}
	case "high":
		return [3]int{180, 40, 45}
	case "medium":
		return [3]int{185, 120, 20}
	case "low":
		return [3]int{20, 120, 145}
	case "info":
		return [3]int{35, 125, 75}
	default:
		return [3]int{90, 100, 115}
	}
}

func pdfCoverage(pdf *fpdf.Fpdf, report Report, translate func(string) string) {
	pdfSection(pdf, "Coverage", translate)
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(45, 58, 76)
	if len(report.Coverage.Kinds) == 0 {
		pdf.MultiCell(0, 5, translate("Evaluated kinds: none"), "", "L", false)
	} else {
		pdf.MultiCell(0, 5, translate("Evaluated kinds: "+strings.Join(report.Coverage.Kinds, ", ")), "", "L", false)
	}
	for _, reason := range report.Coverage.NotEvaluated {
		pdf.MultiCell(0, 5, translate("Not evaluated: "+reason), "", "L", false)
	}
}

func pdfMessages(pdf *fpdf.Fpdf, report Report, translate func(string) string) {
	if len(report.Warnings) > 0 {
		pdfSection(pdf, "Warnings", translate)
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetTextColor(125, 90, 20)
		for _, message := range report.Warnings {
			pdf.MultiCell(0, 4, translate(message), "", "L", false)
		}
	}
	if len(report.Errors) > 0 {
		pdfSection(pdf, "Errors", translate)
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetTextColor(150, 30, 30)
		for _, message := range report.Errors {
			pdf.MultiCell(0, 4, translate(message), "", "L", false)
		}
	}
}

func pdfSection(pdf *fpdf.Fpdf, title string, translate func(string) string) {
	pdf.Ln(5)
	pdf.SetFont("Helvetica", "B", 12)
	pdf.SetTextColor(25, 45, 72)
	pdf.CellFormat(0, 7, translate(title), "", 1, "L", false, 0, "")
	pdf.SetDrawColor(200, 210, 222)
	y := pdf.GetY()
	pdf.Line(15, y, 195, y)
	pdf.Ln(2)
}

func pdfStatusColor(status string) [3]int {
	switch algorithm.Status(status) {
	case algorithm.StatusQuantumBroken, algorithm.StatusClassicallyBroken:
		return [3]int{180, 40, 45}
	case algorithm.StatusClassical, algorithm.StatusDeprecated:
		return [3]int{185, 120, 20}
	case algorithm.StatusWeakened, algorithm.StatusCandidate, algorithm.StatusUnknown:
		return [3]int{130, 70, 150}
	case algorithm.StatusHybrid:
		return [3]int{20, 120, 145}
	case algorithm.StatusPQC, algorithm.StatusAcceptable:
		return [3]int{35, 125, 75}
	default:
		return [3]int{80, 90, 105}
	}
}

func pdfLevelColor(report Report) [3]int {
	if !report.Known {
		return [3]int{130, 70, 150}
	}
	switch report.Level {
	case 0:
		return [3]int{180, 40, 45}
	case 1:
		return [3]int{185, 120, 20}
	case 2:
		return [3]int{20, 120, 145}
	default:
		return [3]int{35, 125, 75}
	}
}

func standardLabel(report Report) string {
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	return standard.Label()
}

func standardReference(report Report) string {
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	if standard.LevelsReference != "" {
		return standard.LevelsReference
	}
	return standard.Reference
}
