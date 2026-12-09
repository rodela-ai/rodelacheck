package check

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func (s Severity) Valid() bool {
	return s.Rank() > 0
}

func ParseSeverity(value string) (Severity, error) {
	s := Severity(strings.ToLower(strings.TrimSpace(value)))
	if !s.Valid() {
		return "", fmt.Errorf("invalid severity %q (want info, low, medium, high or critical)", value)
	}
	return s, nil
}

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

func (c Confidence) Valid() bool {
	return c == ConfidenceHigh || c == ConfidenceMedium || c == ConfidenceLow
}

type Metadata struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Family      string     `json:"family"`
	Profiles    []string   `json:"profiles"`
	Tags        []string   `json:"tags,omitempty"`
	Globs       []string   `json:"globs,omitempty"`
	Remediation string     `json:"remediation,omitempty"`
	References  []string   `json:"references,omitempty"`
}

type Input struct {
	Path    string
	Content []byte
}

type Finding struct {
	CheckID     string     `json:"check_id"`
	Title       string     `json:"title"`
	Severity    Severity   `json:"severity"`
	Path        string     `json:"path"`
	Line        int        `json:"line,omitempty"`
	Column      int        `json:"column,omitempty"`
	Message     string     `json:"message"`
	Evidence    string     `json:"evidence,omitempty"`
	Confidence  Confidence `json:"confidence"`
	Remediation string     `json:"remediation,omitempty"`
	References  []string   `json:"references,omitempty"`
}

type Check interface {
	Meta() Metadata
	Run(ctx context.Context, in Input) ([]Finding, error)
}

func ValidateMetadata(meta Metadata) error {
	if strings.TrimSpace(meta.ID) == "" {
		return fmt.Errorf("check has empty ID")
	}
	if strings.TrimSpace(meta.Title) == "" {
		return fmt.Errorf("%s: empty title", meta.ID)
	}
	if !meta.Severity.Valid() {
		return fmt.Errorf("%s: invalid severity %q", meta.ID, meta.Severity)
	}
	if meta.Confidence == "" {
		meta.Confidence = ConfidenceMedium
	}
	if !meta.Confidence.Valid() {
		return fmt.Errorf("%s: invalid confidence %q", meta.ID, meta.Confidence)
	}
	if strings.TrimSpace(meta.Family) == "" {
		return fmt.Errorf("%s: empty family", meta.ID)
	}
	if len(meta.Profiles) == 0 {
		return fmt.Errorf("%s: no profiles", meta.ID)
	}
	return nil
}

func MakeFinding(meta Metadata, in Input, start, end int, message string, confidence Confidence) Finding {
	line, column := LineColumn(in.Content, start)
	if confidence == "" {
		confidence = meta.Confidence
	}
	return Finding{
		CheckID:     meta.ID,
		Title:       meta.Title,
		Severity:    meta.Severity,
		Path:        in.Path,
		Line:        line,
		Column:      column,
		Message:     message,
		Evidence:    EvidenceAt(in.Content, start, end),
		Confidence:  confidence,
		Remediation: meta.Remediation,
		References:  append([]string(nil), meta.References...),
	}
}

func LineColumn(content []byte, offset int) (int, int) {
	if offset < 0 {
		return 1, 1
	}
	if offset > len(content) {
		offset = len(content)
	}
	line := 1
	last := -1
	for i := 0; i < offset; i++ {
		if content[i] == '\n' {
			line++
			last = i
		}
	}
	return line, offset - last
}

func EvidenceAt(content []byte, start, end int) string {
	if start < 0 || start >= len(content) {
		return ""
	}
	if end < start {
		end = start
	}
	if end > len(content) {
		end = len(content)
	}
	lineStart := start
	for lineStart > 0 && content[lineStart-1] != '\n' {
		lineStart--
	}
	lineEnd := end
	for lineEnd < len(content) && content[lineEnd] != '\n' {
		lineEnd++
	}
	evidence := strings.TrimSpace(string(content[lineStart:lineEnd]))
	if len(evidence) > 240 {
		evidence = evidence[:237] + "..."
	}
	return evidence
}

func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.CheckID != b.CheckID {
			return a.CheckID < b.CheckID
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Evidence < b.Evidence
	})
}
