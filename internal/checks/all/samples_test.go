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
	"testing"
	"time"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

type sample struct {
	path    string
	content string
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
