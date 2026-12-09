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
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return -1
		}
		// Bidirectional controls can spoof file names and evidence.
		if r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) {
			return -1
		}
		if r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, value)
}
