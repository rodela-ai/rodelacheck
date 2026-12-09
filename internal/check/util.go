package check

import "strings"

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
