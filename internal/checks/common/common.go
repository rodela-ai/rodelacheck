package common

import "github.com/rodela-ai/rodelacheck/internal/check"

func Pattern(meta check.Metadata, patterns []check.Pattern) check.Check {
	c, err := check.NewPatternCheck(meta, patterns)
	if err != nil {
		panic(err)
	}
	return c
}

func Line(meta check.Metadata, lineRegex string, required []string, message string) check.Check {
	c, err := check.NewLineTokenCheck(meta, lineRegex, required, message)
	if err != nil {
		panic(err)
	}
	return c
}
