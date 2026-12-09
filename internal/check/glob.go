package check

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

type GlobSet struct {
	patterns []globPattern
}

type globPattern struct {
	re           *regexp.Regexp
	basenameOnly bool
}

func NewGlobSet(patterns []string) (*GlobSet, error) {
	set := &GlobSet{}
	for _, raw := range patterns {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		basenameOnly := !strings.Contains(raw, "/")
		re, err := compileGlob(raw)
		if err != nil {
			return nil, fmt.Errorf("glob %q: %w", raw, err)
		}
		set.patterns = append(set.patterns, globPattern{re: re, basenameOnly: basenameOnly})
	}
	return set, nil
}

func (g *GlobSet) Match(file string) bool {
	if g == nil || len(g.patterns) == 0 {
		return true
	}
	file = strings.TrimPrefix(filepathSlash(file), "./")
	base := path.Base(file)
	for _, p := range g.patterns {
		candidate := file
		if p.basenameOnly {
			candidate = base
		}
		if p.re.MatchString(candidate) {
			return true
		}
	}
	return false
}

func compileGlob(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		switch ch {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				i++
				if i+1 < len(pattern) && pattern[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '/':
			b.WriteString("/")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

func filepathSlash(value string) string {
	return strings.ReplaceAll(value, "\\", "/")
}
