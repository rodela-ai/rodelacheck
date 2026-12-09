package baseline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

func TestFingerprintIsStable(t *testing.T) {
	finding := check.Finding{
		CheckID:  "deps.go_old",
		Path:     "go.mod",
		Message:  "Go older than 1.24",
		Evidence: "go   1.23",
	}
	a := Fingerprint(finding)
	finding.Evidence = "go 1.23"
	if b := Fingerprint(finding); a != b {
		t.Fatalf("fingerprint is not stable: %s vs %s", a, b)
	}
}

func TestSaveLoadFilter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	findings := []check.Finding{
		{CheckID: "deps.go_old", Path: "go.mod", Message: "Go older than 1.24", Evidence: "go 1.23"},
		{CheckID: "ssh.version_old", Path: "sshd_config", Message: "OpenSSH antiguo", Evidence: "OpenSSH_9.6"},
	}
	if err := Save(path, findings); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	b, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	visible, hidden := Filter(findings, b)
	if len(visible) != 0 || hidden != 2 {
		t.Fatalf("expected all baselined, got visible=%d hidden=%d", len(visible), hidden)
	}
}
