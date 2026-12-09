package all

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

type sample struct {
	path    string
	content string
}

func TestTransportGroupsIgnoresGenericGroups(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("transport.groups_no_mlkem")
	if !ok {
		t.Fatal("transport.groups_no_mlkem not registered")
	}
	cases := []struct {
		name string
		path string
		line string
		want bool
	}{
		{"dependabot groups key", ".github/dependabot.yml", "groups:", false},
		{"locale allowed_groups", "en.json", `"allowed_groups": "Allowed groups",`, false},
		{"json groups key", "schema.json", `"groups": [],`, false},
		{"comment about grouped PRs", ".github/workflows/auto-merge.yml", "# Grouped PRs: dependabot.yml configures groups suffixed", false},
		{"generic groups assignment", "settings.conf", "groups = []", false},
		{"nginx ecdh curves", "nginx.conf", "ssl_ecdh_curve secp256r1;", true},
		{"nginx ssl_conf_command", "nginx.conf", "ssl_conf_command Curves secp256r1;", true},
		{"apache curves", "httpd.conf", "SSLOpenSSLConfCmd Curves secp256r1", true},
		{"envoy ecdh_curves", "envoy.yaml", "ecdh_curves: [X25519]", true},
		{"haproxy curves", "haproxy.cfg", "ssl-default-bind-curves secp256r1", true},
		{"openssl curves", "openssl.cnf", "Curves = P-256:X25519", true},
		{"caddy curves", "caddy.json", `"curves": ["X25519"]`, true},
		{"curve preferences", "app.conf", "CurvePreferences: tls.X25519", true},
		{"nginx hybrid", "nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;", false},
		{"openssl hybrid", "openssl.cnf", "Curves = X25519MLKEM768:X25519", false},
		{"caddy hybrid", "caddy.json", `"curves": ["X25519MLKEM768"]`, false},
	}
	for _, tc := range cases {
		findings, err := c.Run(context.Background(), check.Input{Path: tc.path, Content: []byte(tc.line + "\n")})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want && len(findings) == 0 {
			t.Errorf("%s: expected a finding for %q", tc.name, tc.line)
		}
		if !tc.want && len(findings) > 0 {
			t.Errorf("%s: unexpected finding for %q: %+v", tc.name, tc.line, findings)
		}
	}
}

func TestTransportGroupsMultilineAndEdgeCases(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("transport.groups_no_mlkem")
	if !ok {
		t.Fatal("transport.groups_no_mlkem not registered")
	}
	cases := []struct {
		name    string
		path    string
		content string
		want    bool
	}{
		{"envoy multiline hybrid", "envoy.yaml", "ecdh_curves:\n  - X25519MLKEM768\n  - X25519\n", false},
		{"envoy multiline classical", "envoy.yaml", "ecdh_curves:\n  - X25519\n", true},
		{"json compact classical", "caddy.json", `{"curves":["X25519"]}\n`, true},
		{"json compact hybrid", "caddy.json", `{"curves":["X25519MLKEM768","X25519"]}\n`, false},
		{"apache groups", "httpd.conf", "SSLOpenSSLConfCmd Groups secp256r1\n", true},
		{"nginx groups", "nginx.conf", "ssl_conf_command Groups secp256r1;\n", true},
		{"ecdh auto", "nginx.conf", "ssl_ecdh_curve auto;\n", false},
		{"comment does not suppress", "nginx.conf", "ssl_ecdh_curve secp256r1; # TODO add mlkem\n", true},
		{"backslash continuation", "nginx.conf", "ssl_ecdh_curve \\\n  X25519:secp256r1;\n", true},
		{"flow array multiline hybrid", "caddy.json", "\"curves\": [\"X25519\",\n  \"X25519MLKEM768\"]\n", false},
		{"flow array multiline classical", "caddy.json", "\"curves\": [\"X25519\",\n  \"secp256r1\"]\n", true},
		{"flow array same indent hybrid", "caddy.json", "\"curves\": [\"X25519\",\n\"X25519MLKEM768\"]\n", false},
		{"flow array same indent classical", "caddy.json", "\"curves\": [\"X25519\",\n\"secp256r1\"]\n", true},
		{"description string", "caddy.json", `{"description": "foo ecdh_curves: X25519"}\n`, false},
		{"blank and comment before list", "envoy.yaml", "ecdh_curves:\n\n  # groups\n  - X25519MLKEM768\n  - X25519\n", false},
		{"compact ecdh_curves classical", "caddy.json", `{"ecdh_curves":["X25519"]}\n`, true},
		{"compact ecdh_curves hybrid", "caddy.json", `{"ecdh_curves":["X25519MLKEM768"]}\n`, false},
	}
	for _, tc := range cases {
		findings, err := c.Run(context.Background(), check.Input{Path: tc.path, Content: []byte(tc.content)})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want && len(findings) == 0 {
			t.Errorf("%s: expected a finding", tc.name)
		}
		if !tc.want && len(findings) > 0 {
			t.Errorf("%s: unexpected finding: %+v", tc.name, findings)
		}
	}
}

func TestTransportGroupsEvidenceIncludesList(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("transport.groups_no_mlkem")
	if !ok {
		t.Fatal("transport.groups_no_mlkem not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{Path: "envoy.yaml", Content: []byte("ecdh_curves:\n  - X25519\n  - secp256r1\n")})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "X25519") || !strings.Contains(findings[0].Evidence, "secp256r1") {
		t.Fatalf("evidence does not include the list: %q", findings[0].Evidence)
	}
}

func TestTLSCommentsIgnored(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("transport.tls_legacy")
	if !ok {
		t.Fatal("transport.tls_legacy not registered")
	}
	for _, line := range []string{"# ssl_protocols TLSv1;", "# TLSv1 is obsolete"} {
		findings, err := c.Run(context.Background(), check.Input{Path: "nginx.conf", Content: []byte(line + "\n")})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 0 {
			t.Errorf("comment produced a finding: %q: %+v", line, findings)
		}
	}
	findings, err := c.Run(context.Background(), check.Input{Path: "nginx.conf", Content: []byte("ssl_protocols TLSv1;\n")})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("active directive produced %d findings, want 1", len(findings))
	}
}

func TestNodeJavaIgnoreComments(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		id   string
		path string
		line string
		want bool
	}{
		{"node comment", "deps.node_old", "Dockerfile", "# Track Node 20 LTS", false},
		{"node inline comment", "deps.node_old", "Dockerfile", "# Pinned to a specific minor (not floating `node:20-alpine`)", false},
		{"node image", "deps.node_old", "Dockerfile", "FROM node:20.20.2-alpine AS build", true},
		{"node compose image", "deps.node_old", "docker-compose.yml", "image: node:20", true},
		{"node env", "deps.node_old", "Dockerfile", "ENV NODE_VERSION=20", true},
		{"node arg", "deps.node_old", "Dockerfile", "ARG NODE_VERSION=22", true},
		{"node nvmrc", "deps.node_old", ".nvmrc", "20", true},
		{"node nvmrc patch", "deps.node_old", ".nvmrc", "20.11.0", true},
		{"node nvmrc v patch", "deps.node_old", "foo.nvmrc", "v20.11.0", true},
		{"node registry compose", "deps.node_old", "docker-compose.yml", "image: registry:5000/node:20", true},
		{"node clean image", "deps.node_old", "Dockerfile", "FROM node:24-alpine", false},
		{"node ci version", "deps.node_old", ".github/workflows/ci.yml", "node-version: 20", true},
		{"java step name", "deps.java_old", ".github/workflows/release.yml", "- name: Set up JDK 17 (Temurin)", false},
		{"java compose image", "deps.java_old", "docker-compose.yml", "image: openjdk:17", true},
		{"java registry compose", "deps.java_old", "docker-compose.yml", "image: registry:5000/openjdk:17", true},
		{"java maven tag", "deps.java_old", "Dockerfile", "FROM maven:3.9-eclipse-temurin-17", true},
		{"java ci version", "deps.java_old", ".github/workflows/ci.yml", "java-version: '17'", true},
		{"java image", "deps.java_old", "Dockerfile", "FROM openjdk:17", true},
		{"java clean image", "deps.java_old", "Dockerfile", "FROM eclipse-temurin:25", false},
	}
	for _, tc := range cases {
		c, ok := registry.Get(tc.id)
		if !ok {
			t.Fatalf("%s not registered", tc.id)
		}
		findings, err := c.Run(context.Background(), check.Input{Path: tc.path, Content: []byte(tc.line + "\n")})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want && len(findings) == 0 {
			t.Errorf("%s: expected a finding for %q", tc.name, tc.line)
		}
		if !tc.want && len(findings) > 0 {
			t.Errorf("%s: unexpected finding for %q: %+v", tc.name, tc.line, findings)
		}
	}
}

func TestImageEvidenceStopsAtLine(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   string
		line string
	}{
		{"deps.node_old", "image: node:20\nlegacy: value\n"},
		{"deps.java_old", "image: openjdk:17\nlegacy: value\n"},
	} {
		c, ok := registry.Get(tc.id)
		if !ok {
			t.Fatalf("%s not registered", tc.id)
		}
		findings, err := c.Run(context.Background(), check.Input{Path: "docker-compose.yml", Content: []byte(tc.line)})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) == 0 {
			t.Fatalf("%s: expected a finding", tc.id)
		}
		for _, finding := range findings {
			if strings.Contains(finding.Evidence, "legacy") {
				t.Fatalf("%s: evidence leaked the next line: %q", tc.id, finding.Evidence)
			}
		}
	}
}

func TestImageDoesNotCrossLines(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id      string
		content string
	}{
		{"deps.node_old", "image: ubuntu\nlegacy:\nnode:20\n"},
		{"deps.java_old", "image: ubuntu\nlegacy:\nopenjdk:17\n"},
	} {
		c, ok := registry.Get(tc.id)
		if !ok {
			t.Fatalf("%s not registered", tc.id)
		}
		findings, err := c.Run(context.Background(), check.Input{Path: "docker-compose.yml", Content: []byte(tc.content)})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 0 {
			t.Fatalf("%s: unexpected cross-line finding: %+v", tc.id, findings)
		}
	}
}

func TestNodeGlobsExcludeLockfile(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("deps.node_old")
	if !ok {
		t.Fatal("deps.node_old not registered")
	}
	globs, err := check.NewGlobSet(c.Meta().Globs)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{".github/workflows/ci.yml", "Dockerfile", ".nvmrc"} {
		if !globs.Match(path) {
			t.Errorf("expected %s to be scanned", path)
		}
	}
	for _, path := range []string{"package.json", "docs/package.json", "package-lock.json", "packages/whatsapp-gateway/package-lock.json"} {
		if globs.Match(path) {
			t.Errorf("expected %s to be skipped", path)
		}
	}
}

func TestEveryCheckHasPositiveSample(t *testing.T) {
	samples := map[string]sample{
		"transport.tls_legacy":               {"nginx.conf", "ssl_protocols TLSv1 TLSv1.2;\n"},
		"transport.tls12_only":               {"nginx.conf", "ssl_protocols TLSv1.2;\n"},
		"transport.static_rsa":               {"nginx.conf", "ssl_ciphers AES128-SHA;\n"},
		"transport.groups_no_mlkem":          {"nginx.conf", "ssl_ecdh_curve secp256r1;\n"},
		"transport.tls_lib_old":              {"Dockerfile", "RUN openssl version # OpenSSL 3.0.13\n"},
		"ssh.version_old":                    {"sshd_config", "# OpenSSH_9.6\n"},
		"ssh.kex_no_mlkem":                   {"sshd_config", "KexAlgorithms curve25519-sha256\n"},
		"ssh.hostkey_no_mldsa":               {"sshd_config", "HostKeyAlgorithms ssh-ed25519\n"},
		"ssh.casig_no_mldsa":                 {"sshd_config", "CASignatureAlgorithms ssh-ed25519\n"},
		"ssh.warnweak_disabled":              {"ssh_config", "WarnWeakCrypto no\n"},
		"ssh.user_keys_classical":            {"authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@example\n"},
		"pki.rsa_small":                      {"key.pem", rsaCert(t, 2048, time.Now().Add(5*365*24*time.Hour))},
		"pki.ecdsa_classical":                {"key.pem", ecdsaCert(t)},
		"pki.eddsa_classical":                {"key.pem", ed25519Cert(t)},
		"pki.cert_sha1":                      {"key.pem", sha1Cert(t)},
		"pki.cert_expiry_2030":               {"key.pem", rsaCert(t, 3072, time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC))},
		"deps.go_old":                        {"go.mod", "module example.com/demo\n\ngo 1.23\n"},
		"deps.openssl_old":                   {"Dockerfile", "RUN apk add openssl=3.0.13\n"},
		"deps.gnutls_old":                    {"Dockerfile", "RUN apt install gnutls 3.7.9\n"},
		"deps.nss_old":                       {"Dockerfile", "RUN apt install libnss3=3.98\n"},
		"deps.java_old":                      {"Dockerfile", "FROM openjdk:21\n"},
		"deps.node_old":                      {"Dockerfile", "FROM node:20-alpine\n"},
		"linux.rpm_classical":                {"release.yml", "rpmsign --addsign foo.rpm\n"},
		"linux.deb_apt_pqc_gap":              {"Makefile", "apt-ftparchive packages dist > Packages\n"},
		"linux.arch_openpgp_classical":       {"PKGBUILD", "validpgpkeys=('ABC123')\n"},
		"linux.kernel_module_sig_rsa":        {".config", "CONFIG_MODULE_SIG_KEY_TYPE_RSA=y\n"},
		"linux.kernel_module_sig_not_forced": {".config", "# CONFIG_MODULE_SIG_FORCE is not set\n"},
		"linux.ima_evm_classical":            {".config", "CONFIG_IMA_DEFAULT_HASH_SHA1=y\n"},
		"linux.secureboot_classical":         {"sign.sh", "sbsign --key key.pem --cert cert.pem\n"},
		"linux.crypto_policy_no_pq":          {"setup.sh", "update-crypto-policies --set DEFAULT\n"},
	}
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range registry.All() {
		id := c.Meta().ID
		item, ok := samples[id]
		if !ok {
			t.Errorf("no positive sample for %s", id)
			continue
		}
		findings, err := c.Run(context.Background(), check.Input{Path: item.path, Content: []byte(item.content)})
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if len(findings) == 0 {
			t.Errorf("%s: expected a finding for %s", id, item.path)
		}
	}
}

func TestCertCheckAccumulatesBlocks(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("pki.rsa_small")
	if !ok {
		t.Fatal("pki.rsa_small not registered")
	}
	content := rsaCert(t, 2048, time.Now().Add(24*time.Hour)) + rsaCert(t, 2048, time.Now().Add(24*time.Hour))
	findings, err := c.Run(context.Background(), check.Input{Path: "bundle.pem", Content: []byte(content)})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(findings))
	}
}

func TestAPTCheckIgnoresCommandProbes(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("linux.deb_apt_pqc_gap")
	if !ok {
		t.Fatal("linux.deb_apt_pqc_gap not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{
		Path:    "publish.sh",
		Content: []byte("if ! command -v apt-ftparchive >/dev/null 2>&1; then\n  echo missing\nfi\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("command probe must not be flagged: %+v", findings)
	}
}

func TestVersionPatternAliases(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		id      string
		path    string
		content string
	}{
		{"deps.java_old", "Dockerfile", "FROM openjdk:1.8\n"},
		{"deps.node_old", "Dockerfile", "FROM nodejs:20\n"},
	}
	for _, tc := range cases {
		c, ok := registry.Get(tc.id)
		if !ok {
			t.Fatalf("%s not registered", tc.id)
		}
		findings, err := c.Run(context.Background(), check.Input{Path: tc.path, Content: []byte(tc.content)})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) == 0 {
			t.Errorf("%s: expected a finding for %q", tc.id, tc.content)
		}
	}
}

func TestEveryCheckHasNegativeSample(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	clean := map[string]sample{
		"transport.tls_legacy":               {"nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n"},
		"transport.static_rsa":               {"nginx.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n"},
		"transport.groups_no_mlkem":          {"nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;\n"},
		"transport.tls_lib_old":              {"Dockerfile", "RUN openssl version # OpenSSL 3.5.5\n"},
		"ssh.version_old":                    {"sshd_config", "# OpenSSH_10.6\n"},
		"ssh.kex_no_mlkem":                   {"sshd_config", "KexAlgorithms mlkem768x25519-sha256\n"},
		"ssh.hostkey_no_mldsa":               {"sshd_config", "HostKeyAlgorithms ssh-mldsa44-ed25519\n"},
		"ssh.casig_no_mldsa":                 {"sshd_config", "CASignatureAlgorithms ssh-mldsa44-ed25519\n"},
		"pki.rsa_small":                      {"key.pem", rsaCert(t, 3072, time.Now().Add(24*time.Hour))},
		"pki.ecdsa_classical":                {"key.pem", ed25519Cert(t)},
		"pki.eddsa_classical":                {"key.pem", ecdsaCert(t)},
		"pki.cert_sha1":                      {"key.pem", rsaCert(t, 3072, time.Now().Add(24*time.Hour))},
		"deps.openssl_old":                   {"Dockerfile", "RUN apk add openssl=3.5.0\n"},
		"linux.rpm_classical":                {"release.yml", "rpmsign --addsign --rpmv6 --mldsa foo.rpm\n"},
		"linux.kernel_module_sig_rsa":        {".config", "CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_65=y\n"},
		"linux.ima_evm_classical":            {".config", "CONFIG_IMA_DEFAULT_HASH_SHA256=y\n"},
		"linux.secureboot_classical":         {"sign.sh", "sbsign --key key.pem --cert cert.pem --mldsa\n"},
		"transport.tls12_only":               {"nginx.conf", "ssl_protocols TLSv1.3;\n"},
		"ssh.warnweak_disabled":              {"sshd_config", "WarnWeakCrypto yes\n"},
		"ssh.user_keys_classical":            {"authorized_keys", "ssh-mldsa44-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@example\n"},
		"pki.cert_expiry_2030":               {"key.pem", rsaCert(t, 3072, time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC))},
		"deps.go_old":                        {"go.mod", "module example.com/demo\n\ngo 1.24\n"},
		"deps.gnutls_old":                    {"Dockerfile", "RUN apt install gnutls 3.8.0\n"},
		"deps.nss_old":                       {"Dockerfile", "RUN apt install libnss3=3.100\n"},
		"deps.java_old":                      {"Dockerfile", "FROM openjdk:25\n"},
		"deps.node_old":                      {"Dockerfile", "FROM node:24-alpine\n"},
		"linux.deb_apt_pqc_gap":              {"Makefile", "gpg --verify Release.gpg Release\n"},
		"linux.arch_openpgp_classical":       {"PKGBUILD", "pkgname=foo\n"},
		"linux.kernel_module_sig_not_forced": {".config", "CONFIG_MODULE_SIG_FORCE=y\n"},
		"linux.crypto_policy_no_pq":          {"setup.sh", "update-crypto-policies --set DEFAULT:PQ\n"},
	}
	for _, c := range registry.All() {
		meta := c.Meta()
		item, ok := clean[meta.ID]
		if !ok {
			t.Errorf("no negative sample for check %s", meta.ID)
			continue
		}
		findings, err := c.Run(context.Background(), check.Input{Path: item.path, Content: []byte(item.content)})
		if err != nil {
			t.Errorf("%s: %v", meta.ID, err)
			continue
		}
		if len(findings) != 0 {
			t.Errorf("%s: clean sample produced %d findings: %+v", meta.ID, len(findings), findings)
		}
	}
}

func TestWarnWeakCryptoOnSecondLine(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("ssh.warnweak_disabled")
	if !ok {
		t.Fatal("ssh.warnweak_disabled not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{
		Path:    "sshd_config",
		Content: []byte("# comment\nWarnWeakCrypto no\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
}

func TestTLS12IsNotLegacy(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("transport.tls_legacy")
	if !ok {
		t.Fatal("transport.tls_legacy not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{
		Path:    "nginx.conf",
		Content: []byte("ssl_protocols TLSv1.2;\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("TLS 1.2 must not be reported as legacy: %+v", findings)
	}
}

func TestECDSAAllCurves(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("pki.ecdsa_classical")
	if !ok {
		t.Fatal("pki.ecdsa_classical not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{
		Path:    "key.pem",
		Content: []byte(ecdsaCertCurve(t, elliptic.P384())),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("ECDSA P-384 must be reported as classical")
	}
}

func TestCertExpiry2030IgnoresShortLived(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("pki.cert_expiry_2030")
	if !ok {
		t.Fatal("pki.cert_expiry_2030 not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{
		Path:    "key.pem",
		Content: []byte(rsaCert(t, 3072, time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC))),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("short-lived classical certificate must not be reported: %+v", findings)
	}
}

func TestCertExpiry2030DetectsRSAPSS(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := registry.Get("pki.cert_expiry_2030")
	if !ok {
		t.Fatal("pki.cert_expiry_2030 not registered")
	}
	findings, err := c.Run(context.Background(), check.Input{
		Path:    "key.pem",
		Content: []byte(rsaPSScert(t, 3072, time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC))),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("long-lived RSA-PSS certificate must be reported as classical")
	}
}

func createCert(t *testing.T, template *x509.Certificate, publicKey any, privateKey any) string {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func baseTemplate(notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
}

func rsaCert(t *testing.T, bits int, notAfter time.Time) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return createCert(t, baseTemplate(notAfter), &key.PublicKey, key)
}

func ecdsaCert(t *testing.T) string {
	t.Helper()
	return ecdsaCertCurve(t, elliptic.P256())
}

func ecdsaCertCurve(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return createCert(t, baseTemplate(time.Now().Add(5*365*24*time.Hour)), &key.PublicKey, key)
}

func ed25519Cert(t *testing.T) string {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return createCert(t, baseTemplate(time.Now().Add(5*365*24*time.Hour)), publicKey, privateKey)
}

func sha1Cert(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := baseTemplate(time.Now().Add(24 * time.Hour))
	template.SignatureAlgorithm = x509.SHA1WithRSA
	return createCert(t, template, &key.PublicKey, key)
}

func rsaPSScert(t *testing.T, bits int, notAfter time.Time) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := baseTemplate(notAfter)
	template.SignatureAlgorithm = x509.SHA256WithRSAPSS
	return createCert(t, template, &key.PublicKey, key)
}
