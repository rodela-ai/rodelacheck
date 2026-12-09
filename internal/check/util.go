package check

import (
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

func (s Severity) Valid() bool { return s.Rank() > 0 }

func ParseSeverity(value string) (Severity, error) {
	s := Severity(strings.ToLower(strings.TrimSpace(value)))
	if !s.Valid() {
		return "", &ParseError{Value: value, Kind: "severity"}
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

type ParseError struct {
	Value string
	Kind  string
}

func (e *ParseError) Error() string {
	return "invalid " + e.Kind + " " + e.Value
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

func SortStrings(values []string) {
	sort.Strings(values)
}
