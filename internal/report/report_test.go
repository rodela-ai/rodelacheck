package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
	"github.com/rodela-ai/rodelacheck/internal/engine"
)

func sampleReport() Report {
	occurrence := algorithm.Occurrence{
		AlgorithmID:   "rsa",
		AlgorithmName: "RSA",
		Family:        algorithm.FamilySignature,
		Status:        algorithm.StatusQuantumBroken,
		PatternID:     "code.rsa",
		Path:          "main.go",
		Line:          3,
		Column:        10,
		Evidence:      "rsa.GenerateKey",
		Confidence:    "high",
		Artifact:      algorithm.KindCode,
		Context:       "code",
		EvidenceKind:  algorithm.EvidenceDirect,
		Message:       "RSA usage in source code.",
		Standard:      "PKCS#1",
		References:    []string{"https://example.com/rsa"},
	}
	result := engine.Result{
		Occurrences: []algorithm.Occurrence{occurrence},
		Verdict:     algorithm.Evaluate([]algorithm.Occurrence{occurrence}),
		FilesListed: 2,
		Coverage: algorithm.Coverage{
			FilesScanned: 1,
			FilesSkipped: 1,
			Kinds:        []string{"code"},
		},
	}
	return New(result, "nist", ".", "dev")
}

func TestJSONIncludesInventoryAndLevel(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["schema_version"] != "3" || decoded["level"].(float64) != 0 || decoded["known"] != true {
		t.Fatalf("unexpected JSON: %v", decoded)
	}
	standard, ok := decoded["standard"].(map[string]any)
	if !ok || standard["name"] != StandardName || standard["levels_reference"] != StandardLevelsURL || standard["status_reference"] != StandardStatusURL {
		t.Fatalf("unexpected standard reference: %v", decoded["standard"])
	}
	inventory, ok := decoded["inventory"].([]any)
	if !ok || len(inventory) != 1 {
		t.Fatalf("unexpected inventory: %v", decoded["inventory"])
	}
}

func TestTextShowsLevelAndEvidence(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{"RODELA CHECK", "[ LEVEL 0 ]", "[ EVALUATED ]", "FILE", "main.go", "LINE", "3:10", "[QUANTUM-BROKEN]", "[CRITICAL]", "rsa.GenerateKey", "CONDITION", "Evaluated kinds", "RPRS-0.1.md#7-readiness-levels", "RPRS-0.1.md#41-status-semantics", "GUIDE"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestMarkdownListsFindingsFirst(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{"# Post-quantum readiness report", "**Standard:**", "RPRS-0.1.md#7-readiness-levels", "**Status guide:**", "RPRS-0.1.md#41-status-semantics", "## Findings", "| 1 | [CRITICAL] | [QUANTUM-BROKEN] | `RSA` | `main.go` | `3:10` |", "## Brief", "### Inventory", "### Coverage"} {
		if !strings.Contains(text, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, text)
		}
	}
}

func TestSARIFUsesAlgorithmRuleID(t *testing.T) {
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
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 {
		t.Fatalf("unexpected SARIF: %+v", decoded)
	}
	if decoded.Runs[0].Tool.Driver.Rules[0].ID != "algorithm.rsa" {
		t.Fatalf("unexpected rule: %+v", decoded.Runs[0].Tool.Driver.Rules)
	}
	if decoded.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected level: %+v", decoded.Runs[0].Results)
	}
	if decoded.Runs[0].Properties["levels_reference"] != StandardLevelsURL {
		t.Fatalf("missing standard reference: %+v", decoded.Runs[0].Properties)
	}
}

func TestCBOMUsesCycloneDX17(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
		Components []struct {
			Type             string `json:"type"`
			BOMRef           string `json:"bom-ref"`
			CryptoProperties struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.BOMFormat != "CycloneDX" || decoded.SpecVersion != "1.7" {
		t.Fatalf("unexpected CBOM: %+v", decoded)
	}
	if len(decoded.Components) != 1 || decoded.Components[0].BOMRef != "algorithm:rsa" || decoded.Components[0].CryptoProperties.AssetType != "algorithm" {
		t.Fatalf("unexpected components: %+v", decoded.Components)
	}
	foundReference := false
	for _, property := range decoded.Metadata.Properties {
		if property.Name == "rprs:levels-reference" && property.Value == StandardLevelsURL {
			foundReference = true
		}
	}
	foundStatus := false
	for _, property := range decoded.Metadata.Properties {
		if property.Name == "rprs:status-reference" && property.Value == StandardStatusURL {
			foundStatus = true
		}
	}
	if !foundReference || !foundStatus {
		t.Fatalf("missing standard references: %+v", decoded.Metadata.Properties)
	}
}

func TestTextShowsFileLineAndCommit(t *testing.T) {
	rep := sampleReport()
	rep.Commit = "0123456789abcdef0123456789abcdef01234567"
	rep.CommitSubject = "scan the repository"
	rep.Occurrences[0].Commit = rep.Commit
	rep.Occurrences[0].CommitSubject = rep.CommitSubject
	var buf bytes.Buffer
	if err := WriteText(&buf, rep); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{"[COMMIT]", "0123456789ab", "FILE", "main.go", "LINE", "3:10", "EVIDENCE"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestStatusExplanationUsesFamily(t *testing.T) {
	if got := statusExplanation(algorithm.StatusClassical, algorithm.FamilyProtocol); !strings.Contains(got, "protocol") {
		t.Fatalf("protocol explanation: %s", got)
	}
	if got := statusExplanation(algorithm.StatusClassical, algorithm.FamilyKeyExchange); !strings.Contains(got, "public-key") {
		t.Fatalf("key exchange explanation: %s", got)
	}
}

func TestTextColorOption(t *testing.T) {
	var plain bytes.Buffer
	if err := WriteText(&plain, sampleReport()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatal("plain text must not contain ANSI escapes")
	}
	var colored bytes.Buffer
	if err := WriteTextOptions(&colored, sampleReport(), TextOptions{Color: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(colored.String(), "\x1b[") {
		t.Fatal("colored text must contain ANSI escapes")
	}
}

func TestWritePDF(t *testing.T) {
	var buf bytes.Buffer
	if err := WritePDF(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatalf("unexpected PDF header: %q", buf.Bytes()[:min(8, buf.Len())])
	}
	if !bytes.Contains(buf.Bytes(), []byte("%%EOF")) {
		t.Fatal("PDF is missing EOF")
	}
	if buf.Len() < 1000 {
		t.Fatalf("PDF is too small: %d bytes", buf.Len())
	}
}

func TestTextStripsTerminalControlCharacters(t *testing.T) {
	rep := sampleReport()
	rep.Occurrences[0].Path = "evil\x1b[31m.go\u200f"
	rep.Occurrences[0].Evidence = "rsa\x1b[2J.GenerateKey"
	var buf bytes.Buffer
	if err := WriteText(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\x1b[31m") || strings.Contains(buf.String(), "\x1b[2J") || strings.Contains(buf.String(), "\u200f") {
		t.Fatalf("terminal control characters leaked:\n%s", buf.String())
	}
}

func TestTextAndMarkdownStripProfileControlCharacters(t *testing.T) {
	rep := sampleReport()
	rep.Profile = "nist\x1b[31mPWNED\x1b[0m"
	var text bytes.Buffer
	if err := WriteText(&text, rep); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "\x1b[") {
		t.Fatalf("text profile leaked controls: %q", text.String())
	}
	var markdown bytes.Buffer
	if err := WriteMarkdown(&markdown, rep); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(markdown.String(), "\x1b[") {
		t.Fatalf("markdown profile leaked controls: %q", markdown.String())
	}
}
