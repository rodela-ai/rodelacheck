package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/engine"
)

func sampleReport() Report {
	result := engine.Result{
		Findings: []check.Finding{{
			CheckID:    "transport.tls_legacy",
			Title:      "TLS obsoleto",
			Severity:   check.SeverityHigh,
			Path:       "nginx.conf",
			Line:       3,
			Column:     5,
			Message:    "TLS configuration allows obsolete versions.",
			Evidence:   "ssl_protocols TLSv1;",
			Confidence: check.ConfidenceHigh,
		}},
		FilesListed:  2,
		FilesScanned: 1,
		FilesSkipped: 1,
	}
	rep := New(result, "nist", ".", "dev")
	rep.Rules = []check.Metadata{{
		ID:          "transport.tls_legacy",
		Title:       "TLS obsoleto",
		Description: "Description",
		Severity:    check.SeverityHigh,
		Confidence:  check.ConfidenceHigh,
		Family:      "transport",
		Profiles:    []string{"nist"},
		Remediation: "Usar TLS 1.3.",
		References:  []string{"https://example.com"},
	}}
	return rep
}

func TestJSONIsDeterministic(t *testing.T) {
	rep := sampleReport()
	var a, b bytes.Buffer
	if err := WriteJSON(&a, rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&b, rep); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatal("JSON output is not deterministic")
	}
	var decoded map[string]any
	if err := json.Unmarshal(a.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["tool"] != "rodelacheck" || decoded["schema_version"] != "1" {
		t.Fatalf("unexpected JSON: %v", decoded)
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 {
		t.Fatalf("unexpected SARIF: %+v", decoded)
	}
	if len(decoded.Runs[0].Tool.Driver.Rules) != 1 || decoded.Runs[0].Tool.Driver.Rules[0].ID != "transport.tls_legacy" {
		t.Fatalf("unexpected SARIF rules: %+v", decoded.Runs[0].Tool.Driver.Rules)
	}
	if len(decoded.Runs[0].Results) != 1 || decoded.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected SARIF results: %+v", decoded.Runs[0].Results)
	}
}

func TestSARIFOmitsZeroColumn(t *testing.T) {
	rep := sampleReport()
	rep.Findings[0].Column = 0
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte(`"startColumn": 0`)) {
		t.Fatalf("SARIF must not contain startColumn 0:\n%s", buf.String())
	}
}

func TestMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{
		"# Post-quantum readiness report",
		"## `transport.tls_legacy` (high)",
		"| Location | Evidence | Message | Confidence |",
		"`nginx.conf:3:5`",
		"**Remediation:** Usar TLS 1.3.",
		"https://example.com",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, text)
		}
	}
}

func TestMarkdownUsesFindingSeverity(t *testing.T) {
	rep := sampleReport()
	rep.Findings[0].Severity = check.SeverityCritical
	rep.Summary.BySeverity = map[string]int{"critical": 1}
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "## `transport.tls_legacy` (critical)") {
		t.Fatalf("markdown header ignored finding severity:\n%s", buf.String())
	}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{"nginx.conf:3:5", "transport.tls_legacy", "TLS obsoleto", "1 findings", "high: 1", "Findings by check:", "transport.tls_legacy: 1"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output missing %q:\n%s", want, text)
		}
	}
}
