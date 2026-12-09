package check

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
)

type LineTokenCheck struct {
	meta     Metadata
	re       *regexp.Regexp
	required []string
	message  string
}

func NewLineTokenCheck(meta Metadata, lineRegex string, required []string, message string) (*LineTokenCheck, error) {
	if meta.Confidence == "" {
		meta.Confidence = ConfidenceMedium
	}
	if err := ValidateMetadata(meta); err != nil {
		return nil, err
	}
	if len(required) == 0 {
		return nil, fmt.Errorf("%s: no required tokens", meta.ID)
	}
	re, err := regexp.Compile(lineRegex)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid line regex %q: %w", meta.ID, lineRegex, err)
	}
	lowered := make([]string, 0, len(required))
	for _, token := range required {
		lowered = append(lowered, strings.ToLower(token))
	}
	if message == "" {
		message = meta.Title
	}
	return &LineTokenCheck{meta: meta, re: re, required: lowered, message: message}, nil
}

func (c *LineTokenCheck) Meta() Metadata { return c.meta }

func (c *LineTokenCheck) Run(ctx context.Context, in Input) ([]Finding, error) {
	var findings []Finding
	physical := bytes.Split(in.Content, []byte("\n"))
	var logical []byte
	start := 0
	offset := 0
	evaluate := func() {
		if len(logical) == 0 {
			return
		}
		if c.re.Match(logical) {
			lower := strings.ToLower(string(logical))
			ok := false
			for _, token := range c.required {
				if strings.Contains(lower, token) {
					ok = true
					break
				}
			}
			if !ok {
				findings = append(findings, MakeFinding(c.meta, in, start, start+len(logical), c.message, c.meta.Confidence))
			}
		}
		logical = logical[:0]
	}
	for i, line := range physical {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		trimmed := bytes.TrimRight(line, " \t\r")
		if len(logical) == 0 {
			start = offset
		}
		if len(logical) > 0 {
			logical = append(logical, ' ')
		}
		logical = append(logical, trimmed...)
		continuation := bytes.HasSuffix(trimmed, []byte("\\"))
		if continuation {
			logical = logical[:len(logical)-1]
		}
		if !continuation || i == len(physical)-1 {
			evaluate()
		}
		offset += len(line) + 1
	}
	evaluate()
	return findings, nil
}
