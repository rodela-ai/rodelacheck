package engine

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/all"
	"github.com/rodela-ai/rodelacheck/internal/source"
)

func TestRunFindsAuthFirstIssues(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "nginx.conf", "ssl_protocols TLSv1 TLSv1.2;\n")
	write(t, dir, "go.mod", "module example.com/demo\n\ngo 1.23\n")
	write(t, dir, "authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey user@example\n")
	write(t, dir, "key.pem", testRSAKey(t))

	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := all.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	result, err := Run(context.Background(), Options{
		Source:  src,
		Checks:  registry.All(),
		Workers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, finding := range result.Findings {
		ids[finding.CheckID] = true
	}
	for _, want := range []string{"transport.tls_legacy", "deps.go_old", "ssh.user_keys_classical", "pki.rsa_small"} {
		if !ids[want] {
			t.Errorf("missing finding %s; got %v", want, ids)
		}
	}
}

func TestRunHonorsIgnoreAndSeverityOverride(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "nginx.conf", "ssl_protocols TLSv1;\n")
	write(t, dir, "go.mod", "module example.com/demo\n\ngo 1.23\n")
	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := all.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	result, err := Run(context.Background(), Options{
		Source:            src,
		Checks:            registry.All(),
		Ignore:            []string{"*.conf"},
		SeverityOverrides: map[string]check.Severity{"deps.go_old": check.SeverityCritical},
		Workers:           1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range result.Findings {
		if finding.CheckID == "transport.tls_legacy" {
			t.Fatal("ignored file produced a finding")
		}
		if finding.CheckID == "deps.go_old" && string(finding.Severity) != "critical" {
			t.Fatalf("severity override not applied: %s", finding.Severity)
		}
	}
}

func TestRunSkipsOversizedFilesAsWarnings(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "big.conf", strings.Repeat("a", 2048))
	src, err := source.NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := all.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	result, err := Run(context.Background(), Options{
		Source:      src,
		Checks:      registry.All(),
		MaxFileSize: 1024,
		Workers:     1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("oversized file must be a warning, got errors: %v", result.Errors)
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected an oversized-file warning")
	}
	if result.FilesSkipped != 1 {
		t.Fatalf("got %d skipped files, want 1", result.FilesSkipped)
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testRSAKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
