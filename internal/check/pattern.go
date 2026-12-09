package check

import (
	"context"
	"fmt"
	"regexp"
)

type Pattern struct {
	Regex      string
	PathRegex  string
	Message    string
	Confidence Confidence
}

type PatternCheck struct {
	meta     Metadata
	patterns []compiledPattern
}

type compiledPattern struct {
	re     *regexp.Regexp
	pathRe *regexp.Regexp
	msg    string
	conf   Confidence
}

func NewPatternCheck(meta Metadata, patterns []Pattern) (*PatternCheck, error) {
	if meta.Confidence == "" {
		meta.Confidence = ConfidenceMedium
	}
	if err := ValidateMetadata(meta); err != nil {
		return nil, err
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("%s: no patterns", meta.ID)
	}
	check := &PatternCheck{meta: meta}
	for _, p := range patterns {
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid regex %q: %w", meta.ID, p.Regex, err)
		}
		conf := p.Confidence
		if conf == "" {
			conf = meta.Confidence
		}
		if !conf.Valid() {
			return nil, fmt.Errorf("%s: invalid pattern confidence %q", meta.ID, conf)
		}
		msg := p.Message
		if msg == "" {
			msg = meta.Title
		}
		var pathRe *regexp.Regexp
		if p.PathRegex != "" {
			pathRe, err = regexp.Compile(p.PathRegex)
			if err != nil {
				return nil, fmt.Errorf("%s: invalid path regex %q: %w", meta.ID, p.PathRegex, err)
			}
		}
		check.patterns = append(check.patterns, compiledPattern{re: re, pathRe: pathRe, msg: msg, conf: conf})
	}
	return check, nil
}

func (c *PatternCheck) Meta() Metadata { return c.meta }

func (c *PatternCheck) Run(ctx context.Context, in Input) ([]Finding, error) {
	var findings []Finding
	seen := make(map[string]struct{})
	for _, p := range c.patterns {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		if p.pathRe != nil && !p.pathRe.MatchString(in.Path) {
			continue
		}
		for _, match := range p.re.FindAllIndex(in.Content, -1) {
			start, end := match[0], match[1]
			line, _ := LineColumn(in.Content, start)
			key := fmt.Sprintf("%d", line)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			findings = append(findings, MakeFinding(c.meta, in, start, end, p.msg, p.conf))
		}
	}
	return findings, nil
}
