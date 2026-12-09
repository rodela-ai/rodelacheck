package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/testdata"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	if os.Getenv("RODELACHECK_CACHE") == "" {
		dir := t.TempDir()
		if err := testdata.Write(dir); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RODELACHECK_CACHE", dir)
	}
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestAlgorithmsList(t *testing.T) {
	code, stdout, stderr := run(t, "algorithms", "list")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "rsa") || !strings.Contains(stdout, "ml-kem") {
		t.Fatalf("unexpected list:\n%s", stdout)
	}
}

func TestAlgorithmsExplain(t *testing.T) {
	code, stdout, stderr := run(t, "algorithms", "explain", "rsa")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "Status: quantum-broken") {
		t.Fatalf("unexpected explain:\n%s", stdout)
	}
}

func TestScanMarkdown(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "nginx.conf", "ssl_protocols TLSv1.2;\n")
	code, stdout, stderr := run(t, "scan", dir, "--format", "markdown", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"# Post-quantum readiness report", "## Inventory", "tls-1.2"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("markdown missing %q:\n%s", want, stdout)
		}
	}
}

func TestScanFailsOnClassicalByDefault(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\nimport \"crypto/rsa\"\n")
	code, _, stderr := run(t, "scan", dir)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, stderr)
	}
	code, _, stderr = run(t, "scan", dir, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d, want 0: %s", code, stderr)
	}
}

func TestScanDoesNotReportDependencyVersions(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/demo\n\ngo 1.21\n")
	writeFile(t, dir, "package.json", `{"engines":{"node":">=18"}}`)
	code, stdout, stderr := run(t, "scan", dir, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Contains(stdout, "Occurrences: 0") == false && strings.Contains(stdout, "Occurrences:") {
		t.Fatalf("dependency versions produced occurrences:\n%s", stdout)
	}
	if strings.Contains(stdout, "deps.") {
		t.Fatalf("dependency version check leaked into output:\n%s", stdout)
	}
}

func TestScanCBOM(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\nimport \"crypto/rsa\"\n")
	code, stdout, stderr := run(t, "scan", dir, "--format", "cbom", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, `"bomFormat": "CycloneDX"`) || !strings.Contains(stdout, `"specVersion": "1.7"`) {
		t.Fatalf("unexpected CBOM:\n%s", stdout)
	}
}

func TestScanIncludeDeclared(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "README.md", "The service uses RSA.\n")
	code, stdout, stderr := run(t, "scan", dir, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Contains(stdout, "rsa") {
		t.Fatalf("declared text should be skipped by default:\n%s", stdout)
	}
	code, stdout, stderr = run(t, "scan", dir, "--include-declared", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "rsa") || !strings.Contains(stdout, "declared") {
		t.Fatalf("declared text was not reported:\n%s", stdout)
	}
}

func TestScanColorAndPDF(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\nimport \"crypto/rsa\"\n")
	code, stdout, stderr := run(t, "scan", dir, "--color", "always", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "\x1b[") {
		t.Fatal("expected ANSI color output")
	}
	code, stdout, stderr = run(t, "scan", dir, "--color", "never", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Fatal("unexpected ANSI color output")
	}
	code, stdout, stderr = run(t, "scan", dir, "--format", "pdf", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.HasPrefix(stdout, "%PDF-") {
		t.Fatalf("unexpected PDF output prefix: %q", stdout[:min(8, len(stdout))])
	}
	code, stdout, stderr = run(t, "scan", dir, "--format", "md", "--fail-on", "none")
	if code != 0 || !strings.Contains(stdout, "## Inventory") {
		t.Fatalf("md alias failed: exit %d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func TestOutputDashIsStdout(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\nimport \"crypto/rsa\"\n")
	code, stdout, stderr := run(t, "scan", dir, "--output", "-", "--format", "json", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, `"schema_version": "3"`) {
		t.Fatalf("unexpected output: %s", stdout)
	}
}

func TestBaselineRecomputesVerdict(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\nimport \"crypto/rsa\"\n")
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	code, _, stderr := run(t, "scan", dir, "--write-baseline", baseline, "--fail-on", "none")
	if code != 0 {
		t.Fatalf("write baseline: exit %d: %s", code, stderr)
	}
	code, stdout, stderr := run(t, "scan", dir, "--baseline", baseline, "--fail-on", "classical")
	if code != 0 {
		t.Fatalf("baselined classical scan should pass: exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "[ LEVEL 0 ]  [ UNKNOWN ]") {
		t.Fatalf("baseline must recompute the level: %s", stdout)
	}
	code, _, _ = run(t, "scan", dir, "--baseline", baseline, "--fail-on", "1")
	if code != 1 {
		t.Fatalf("unknown level must fail --fail-on 1, got %d", code)
	}
}
