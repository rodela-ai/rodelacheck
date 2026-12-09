package check

import "strings"

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

func (c Confidence) Valid() bool {
	return c == ConfidenceHigh || c == ConfidenceMedium || c == ConfidenceLow
}

func ParseConfidence(value string) (Confidence, error) {
	c := Confidence(strings.ToLower(strings.TrimSpace(value)))
	if !c.Valid() {
		return "", &ParseError{Value: value, Kind: "confidence"}
	}
	return c, nil
}

type ParseError struct {
	Value string
	Kind  string
}

func (e *ParseError) Error() string {
	return "invalid " + e.Kind + " " + e.Value
}
