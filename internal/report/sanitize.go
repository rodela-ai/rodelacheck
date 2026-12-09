package report

import "strings"

// sanitizeText removes terminal control characters from untrusted file paths
// and evidence fragments. Color output adds ANSI itself; scanned content must
// never be able to inject escape sequences.
func sanitizeText(value string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\n', '\r':
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
}
