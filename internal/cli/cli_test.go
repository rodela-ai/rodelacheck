package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersion(t *testing.T) {
	code, stdout, stderr := run(t, "version")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !bytes.Contains([]byte(stdout), []byte("rodelacheck")) {
		t.Fatalf("unexpected version output: %q", stdout)
	}
}

func TestChecksList(t *testing.T) {
	code, stdout, stderr := run(t, "checks", "list")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"transport.tls_legacy", "auth-2029", "linux.secureboot_classical"} {
		if !bytes.Contains([]byte(stdout), []byte(want)) {
			t.Fatalf("checks list missing %q", want)
		}
	}
}

func TestChecksExplain(t *testing.T) {
	code, stdout, stderr := run(t, "checks", "explain", "ssh.version_old")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !bytes.Contains([]byte(stdout), []byte("Remediation:")) {
		t.Fatalf("explain missing remediation: %s", stdout)
	}
}

func TestScanJSON(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	code, stdout, stderr := run(t, "scan", dir, "--format", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var decoded struct {
		Tool     string `json:"tool"`
		Findings []any  `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Tool != "rodelacheck" || len(decoded.Findings) == 0 {
		t.Fatalf("unexpected scan output: %+v", decoded)
	}
}

func TestScanFailOn(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	code, _, stderr := run(t, "scan", dir, "--format", "json", "--fail-on", "high")
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, stderr)
	}
}

func TestScanSARIF(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	code, stdout, stderr := run(t, "scan", dir, "--format", "sarif", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var decoded struct {
		Version string `json:"version"`
		Runs    []any  `json:"runs"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 {
		t.Fatalf("unexpected SARIF: %+v", decoded)
	}
}

func TestScanMarkdown(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	code, stdout, stderr := run(t, "scan", dir, "--format", "markdown", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"# Post-quantum readiness report", "transport.tls_legacy", "**Remediation:**"} {
		if !bytes.Contains([]byte(stdout), []byte(want)) {
			t.Fatalf("markdown output missing %q", want)
		}
	}
}

func TestScanBaseline(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	baselinePath := filepath.Join(dir, "baseline.json")
	code, _, stderr := run(t, "scan", dir, "--write-baseline", baselinePath, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("write baseline exit %d: %s", code, stderr)
	}
	code, stdout, stderr := run(t, "scan", dir, "--baseline", baselinePath, "--format", "json", "--fail-on", "high")
	if code != 0 {
		t.Fatalf("baseline exit %d: %s", code, stderr)
	}
	var decoded struct {
		Summary struct {
			Baselined int `json:"baselined"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Summary.Baselined == 0 {
		t.Fatal("baseline did not suppress findings")
	}
}

func TestScanClean(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := run(t, "scan", dir, "--format", "json", "--fail-on", "high")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var decoded struct {
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Findings) != 0 {
		t.Fatalf("expected no findings, got %d", len(decoded.Findings))
	}
}

func TestConfigIgnore(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	writeFile(t, dir, "rodelacheck.yaml", "ignore:\n  - nginx.conf\n")
	code, stdout, stderr := run(t, "scan", dir, "--format", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var decoded struct {
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Findings) != 0 {
		t.Fatalf("config ignore did not apply: %+v", decoded.Findings)
	}
}

func TestScanOversizedFileIsWarning(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", strings.Repeat("a", 5<<20))
	code, stdout, stderr := run(t, "scan", dir, "--format", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d, want 0: %s", code, stderr)
	}
	var decoded struct {
		Warnings []string `json:"warnings"`
		Summary  struct {
			FilesSkipped int `json:"files_skipped"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Warnings) == 0 {
		t.Fatal("expected an oversized-file warning")
	}
	if decoded.Summary.FilesSkipped != 1 {
		t.Fatalf("got %d skipped files, want 1", decoded.Summary.FilesSkipped)
	}
}

func TestInvalidFormatDoesNotCreateOutput(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "out.txt")
	code, _, stderr := run(t, "scan", dir, "--format", "bogus", "--output", output)
	if code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, stderr)
	}
	if _, err := os.Stat(output); err == nil {
		t.Fatal("invalid format must not create the output file")
	}
}

func TestNormalizeScanArgsPreservesTerminator(t *testing.T) {
	got := normalizeScanArgs([]string{"--", "-weird"})
	want := []string{"--", "-weird"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestUnknownSeverityOverride(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "rodelacheck.yaml", "severity_overrides:\n  pki.not_a_check: high\n")
	code, _, stderr := run(t, "scan", dir, "--fail-on", "none")
	if code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, stderr)
	}
	if !bytes.Contains([]byte(stderr), []byte("severity_overrides")) {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
}

func TestUnknownExclude(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "rodelacheck.yaml", "exclude:\n  - pki.not_a_check\n")
	code, _, stderr := run(t, "scan", dir, "--fail-on", "none")
	if code != 2 {
		t.Fatalf("exit %d, want 2: %s", code, stderr)
	}
	if !bytes.Contains([]byte(stderr), []byte("exclude")) {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
