package transport

import (
	"context"
	"regexp"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

var groupsDirective = regexp.MustCompile(`(?i)^\s*(?:ssl_ecdh_curve\b|ssl_conf_command\s+(?:Curves|Groups)\b|SSLOpenSSLConfCmd\s+(?:Curves|Groups)\b|ssl-default-bind-curves\b|CurvePreferences\s*[:=]|(?:Curves|Groups)\s*=)`)
var curvesKey = regexp.MustCompile(`(?i)^\s*["']?(?:curves|ecdh_curves)["']?[ \t]*:`)
var compactCurvesKey = regexp.MustCompile(`(?i)(?:^|[{,])[ \t]*["'](?:curves|ecdh_curves)["'][ \t]*:`)

type groupsCheck struct {
	meta check.Metadata
}

func newGroupsCheck(meta check.Metadata) check.Check {
	if meta.Confidence == "" {
		meta.Confidence = check.ConfidenceHigh
	}
	if err := check.ValidateMetadata(meta); err != nil {
		panic(err)
	}
	return &groupsCheck{meta: meta}
}

func (c *groupsCheck) Meta() check.Metadata { return c.meta }

func (c *groupsCheck) Run(ctx context.Context, in check.Input) ([]check.Finding, error) {
	lines := strings.Split(string(in.Content), "\n")
	offsets := make([]int, len(lines)+1)
	for i, line := range lines {
		offsets[i+1] = offsets[i] + len(line) + 1
	}
	var findings []check.Finding
	seen := make(map[int]bool)
	for i, raw := range lines {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		line := strings.TrimSuffix(raw, "\r")
		clean := stripInlineComment(line)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		value := ""
		explicit := false
		if match := curvesKey.FindStringIndex(clean); match != nil {
			value = strings.TrimSpace(clean[match[1]:])
			explicit = true
		} else if match := compactCurvesKey.FindStringIndex(clean); match != nil {
			value = strings.TrimSpace(clean[match[1]:])
			explicit = true
		} else if match := groupsDirective.FindStringIndex(clean); match != nil {
			value = strings.TrimSpace(strings.TrimLeft(clean[match[1]:], ":= "))
			explicit = true
		}
		if !explicit {
			continue
		}
		endLine := i
		if strings.HasSuffix(strings.TrimSpace(value), "\\") {
			value, endLine = collectBackslash(lines, i, value)
		} else if needsBracketContinuation(value) {
			value, endLine = collectBracket(lines, i, value)
		} else if strings.TrimSpace(value) == "" {
			value, endLine = collectIndented(lines, i, leadingSpaces(clean), value)
		}
		if !looksLikeTLSGroups(value) || containsMLKEM(value) {
			continue
		}
		if seen[i] {
			continue
		}
		seen[i] = true
		start := offsets[i]
		end := offsets[endLine] + len(lines[endLine])
		findings = append(findings, check.MakeFinding(c.meta, in, start, end, "Explicit TLS group list without hybrid ML-KEM.", c.meta.Confidence))
	}
	return findings, nil
}

func needsBracketContinuation(value string) bool {
	value = strings.TrimSpace(value)
	return strings.Count(value, "[") > strings.Count(value, "]") || strings.Count(value, "{") > strings.Count(value, "}")
}

func collectBackslash(lines []string, index int, initial string) (string, int) {
	value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(initial), "\\"))
	end := index
	for j := index + 1; j < len(lines) && j <= index+20; j++ {
		next := strings.TrimSpace(stripInlineComment(lines[j]))
		value += " " + strings.TrimSuffix(next, "\\")
		end = j
		if !strings.HasSuffix(next, "\\") {
			break
		}
	}
	return value, end
}

func collectBracket(lines []string, index int, initial string) (string, int) {
	value := initial
	end := index
	for j := index + 1; j < len(lines) && j <= index+20; j++ {
		next := strings.TrimSpace(stripInlineComment(lines[j]))
		value += " " + next
		end = j
		if !needsBracketContinuation(value) {
			break
		}
	}
	return value, end
}

func collectIndented(lines []string, index, keyIndent int, initial string) (string, int) {
	value := initial
	end := index
	for j := index + 1; j < len(lines) && j <= index+20; j++ {
		next := strings.TrimSuffix(lines[j], "\r")
		clean := stripInlineComment(next)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(clean)
		if indent <= keyIndent && !strings.HasPrefix(trimmed, "-") && !strings.HasPrefix(trimmed, "]") && !strings.HasPrefix(trimmed, "}") {
			break
		}
		value += " " + trimmed
		end = j
		if strings.Contains(trimmed, "]") || strings.Contains(trimmed, "}") {
			break
		}
	}
	return value, end
}

func stripInlineComment(line string) string {
	if index := strings.IndexByte(line, '#'); index >= 0 {
		return line[:index]
	}
	return line
}

func leadingSpaces(line string) int {
	count := 0
	for _, r := range line {
		if r == ' ' || r == '\t' {
			count++
			continue
		}
		break
	}
	return count
}

func containsMLKEM(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(lower, "mlkem") || strings.Contains(lower, "x25519mlkem768")
}

func looksLikeTLSGroups(value string) bool {
	lower := strings.ToLower(value)
	if strings.TrimSpace(lower) == "auto" {
		return false
	}
	for _, token := range []string{"x25519", "p-256", "p-384", "p-521", "secp", "prime256v1", "mlkem", "x448", "curve25519"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}
