package check

import (
	"context"
	"testing"
)

func TestLineTokenCheckHandlesContinuations(t *testing.T) {
	c, err := NewLineTokenCheck(Metadata{
		ID:          "test.kex",
		Title:       "Kex",
		Description: "Kex",
		Severity:    SeverityHigh,
		Confidence:  ConfidenceHigh,
		Family:      "test",
		Profiles:    []string{"nist"},
	}, `(?i)^\s*KexAlgorithms\b`, []string{"mlkem"}, "KexAlgorithms without ML-KEM")
	if err != nil {
		t.Fatal(err)
	}
	clean := "KexAlgorithms curve25519-sha256 \\\n    mlkem768x25519-sha256\n"
	findings, err := c.Run(context.Background(), Input{Path: "sshd_config", Content: []byte(clean)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("continuation with mlkem must not be flagged: %+v", findings)
	}
	dirty := "KexAlgorithms curve25519-sha256\n"
	findings, err = c.Run(context.Background(), Input{Path: "sshd_config", Content: []byte(dirty)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("classical KexAlgorithms must be flagged once, got %d", len(findings))
	}
}
