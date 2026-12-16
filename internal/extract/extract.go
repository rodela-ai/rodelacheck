package extract

import (
	"context"
	"path"
	"sort"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/check"
)

type Input struct {
	Path    string
	Content []byte
	Kind    algorithm.Kind
}

type PatternExtractor struct {
	catalog  *algorithm.Catalog
	patterns *algorithm.PatternSet
}

func NewPatternExtractor(catalog *algorithm.Catalog, patterns *algorithm.PatternSet) *PatternExtractor {
	return &PatternExtractor{catalog: catalog, patterns: patterns}
}

func KindForPath(file string) algorithm.Kind {
	base := strings.ToLower(path.Base(file))
	ext := strings.ToLower(path.Ext(base))

	if ext == ".md" || ext == ".txt" || ext == ".rst" || ext == ".adoc" || ext == ".prompt" {
		return algorithm.KindText
	}
	if isCodeExt(ext) {
		return algorithm.KindCode
	}
	if isGatewayName(base) {
		return algorithm.KindGateway
	}
	if isConfigName(base, ext) {
		return algorithm.KindConfig
	}
	return ""
}

func isCodeExt(ext string) bool {
	switch ext {
	case ".rs", ".go", ".py", ".js", ".ts", ".java", ".c", ".h", ".cpp", ".cc", ".cs", ".rb", ".php", ".kt", ".swift":
		return true
	default:
		return false
	}
}

func isGatewayName(base string) bool {
	for _, token := range []string{"openapi", "swagger", "gateway", "api-gateway", "traefik", "caddy", "envoy"} {
		if strings.Contains(base, token) {
			return true
		}
	}
	return false
}

func isConfigName(base, ext string) bool {
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || base == "makefile" ||
		base == "authorized_keys" || base == "sshd_config" || base == "ssh_config" ||
		base == ".gitconfig" || strings.HasSuffix(base, ".pub") {
		return true
	}
	switch ext {
	case ".conf", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json", ".xml", ".properties", ".sh", ".env":
		return true
	default:
		return false
	}
}

func (e *PatternExtractor) Extract(ctx context.Context, in Input) ([]algorithm.Occurrence, error) {
	if e == nil || e.catalog == nil || e.patterns == nil || len(in.Content) == 0 {
		return nil, nil
	}
	evidenceKind := algorithm.EvidenceDirect
	if in.Kind == algorithm.KindText {
		evidenceKind = algorithm.EvidenceDeclared
	}
	var occurrences []algorithm.Occurrence
	seen := make(map[string]bool)
	for _, pattern := range e.patterns.Select(in.Kind, in.Path) {
		if err := ctx.Err(); err != nil {
			return occurrences, err
		}
		algorithmInfo, ok := e.catalog.ByID(pattern.Algorithm)
		if !ok {
			continue
		}
		for _, match := range pattern.Match(in.Content) {
			if len(match) != 2 {
				continue
			}
			start, end := match[0], match[1]
			if (in.Kind == algorithm.KindCode || in.Kind == algorithm.KindConfig || in.Kind == algorithm.KindGateway) && inComment(in.Content, start) {
				continue
			}
			line, column := check.LineColumn(in.Content, start)
			if isCompositeComponent(in.Content, start, end, pattern.ID) {
				continue
			}
			key := algorithmInfo.ID + "|" + pattern.ID + "|" + itoa(line)
			if seen[key] {
				continue
			}
			seen[key] = true
			context := pattern.Context
			if isTestPath(in.Path) {
				context = "test"
			}
			occurrence := algorithm.Occurrence{
				AlgorithmID:   algorithmInfo.ID,
				AlgorithmName: algorithmInfo.Name,
				Family:        algorithmInfo.Family,
				Status:        algorithmInfo.Status,
				Severity:      algorithmInfo.Status.Severity(),
				PatternID:     pattern.ID,
				Path:          in.Path,
				Line:          line,
				Column:        column,
				Evidence:      check.EvidenceAt(in.Content, start, end),
				Confidence:    pattern.Confidence,
				Artifact:      in.Kind,
				Context:       context,
				EvidenceKind:  evidenceKind,
				Message:       pattern.Message,
			}
			if len(algorithmInfo.Standards) > 0 {
				occurrence.Standard = algorithmInfo.Standards[0]
			}
			occurrence.References = append([]string(nil), algorithmInfo.References...)
			occurrences = append(occurrences, occurrence)
		}
	}
	sort.SliceStable(occurrences, func(i, j int) bool {
		if occurrences[i].Path != occurrences[j].Path {
			return occurrences[i].Path < occurrences[j].Path
		}
		if occurrences[i].Line != occurrences[j].Line {
			return occurrences[i].Line < occurrences[j].Line
		}
		if occurrences[i].AlgorithmID != occurrences[j].AlgorithmID {
			return occurrences[i].AlgorithmID < occurrences[j].AlgorithmID
		}
		return occurrences[i].PatternID < occurrences[j].PatternID
	})
	return occurrences, nil
}

// shortcut: OpenSSH composite identifiers contain ML-DSA and Ed25519 substrings.
// Skip those component matches until patterns can carry explicit exclusions.
func isCompositeComponent(content []byte, start, end int, patternID string) bool {
	if strings.Contains(patternID, "mldsa44ed25519") {
		return false
	}
	lineStart := start
	for lineStart > 0 && content[lineStart-1] != '\n' {
		lineStart--
	}
	lineEnd := end
	for lineEnd < len(content) && content[lineEnd] != '\n' {
		lineEnd++
	}
	line := strings.ToLower(string(content[lineStart:lineEnd]))
	for _, token := range []string{"ssh-mldsa44-ed25519", "mldsa44-ed25519"} {
		for search := 0; search < len(line); {
			index := strings.Index(line[search:], token)
			if index < 0 {
				break
			}
			index += search
			tokenStart := lineStart + index
			tokenEnd := tokenStart + len(token)
			if start >= tokenStart && end <= tokenEnd {
				return true
			}
			search = index + len(token)
		}
	}
	return false
}

func inComment(content []byte, offset int) bool {
	lineStart := offset
	for lineStart > 0 && content[lineStart-1] != '\n' {
		lineStart--
	}
	prefix := content[lineStart:offset]
	for i := 0; i < len(prefix); i++ {
		if prefix[i] == '#' {
			return true
		}
		if prefix[i] == '/' && i+1 < len(prefix) && (prefix[i+1] == '/' || prefix[i+1] == '*') {
			return true
		}
	}
	return false
}

func isTestPath(file string) bool {
	lower := strings.ToLower(filepathSlash(file))
	base := path.Base(lower)
	if strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".spec.js") || strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".spec.ts") || strings.HasSuffix(base, "_test.py") {
		return true
	}
	for _, marker := range []string{"/testdata/", "/tests/", "/test/", "/__tests__/", "/spec/"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func filepathSlash(value string) string {
	return strings.ReplaceAll(value, "\\", "/")
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}
