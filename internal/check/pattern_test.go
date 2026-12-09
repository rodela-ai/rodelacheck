package check

import (
	"context"
	"testing"
)

func TestPatternCheckDeduplicatesSameLine(t *testing.T) {
	c, err := NewPatternCheck(Metadata{
		ID:          "test.duplicate",
		Title:       "Duplicate",
		Description: "Duplicate pattern",
		Severity:    SeverityHigh,
		Confidence:  ConfidenceHigh,
		Family:      "test",
		Profiles:    []string{"nist"},
	}, []Pattern{
		{Regex: `TLSv1`, Message: "first message"},
		{Regex: `TLSv1`, Message: "second message"},
	})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := c.Run(context.Background(), Input{Path: "nginx.conf", Content: []byte("ssl_protocols TLSv1;\n")})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
}
