package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

var allProfiles = []string{"nist", "cnsa2", "ai-resilience", "auth-2029"}

var pkiGlobs = []string{"*.pem", "*.crt", "*.cer", "*.key", "*.der"}

type kind int

const (
	kindRSASmall kind = iota
	kindECDSA
	kindEdDSA
	kindCertSHA1
	kindCertExpiry2030
)

type certCheck struct {
	meta check.Metadata
	kind kind
}

func (c *certCheck) Meta() check.Metadata { return c.meta }

func (c *certCheck) Run(ctx context.Context, in check.Input) ([]check.Finding, error) {
	var findings []check.Finding
	for _, block := range parseBlocks(in.Content) {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		message, ok := c.evaluate(block)
		if !ok {
			continue
		}
		findings = append(findings, check.MakeFinding(c.meta, in, block.offset, block.offset+block.length, message, c.meta.Confidence))
	}
	return findings, nil
}

type block struct {
	offset int
	length int
	cert   *x509.Certificate
	key    any
}

func (c *certCheck) evaluate(b block) (string, bool) {
	switch c.kind {
	case kindRSASmall:
		if bits, ok := rsaBits(b); ok && bits < 3072 {
			return fmt.Sprintf("RSA key of %d bits; NIST IR 8547 deprecates RSA after 2030.", bits), true
		}
	case kindECDSA:
		if isECDSA(b) {
			return "Classical ECDSA key; NIST IR 8547 deprecates ECDSA after 2030.", true
		}
	case kindEdDSA:
		if isEdDSA(b) {
			return "Ed25519/EdDSA key; NIST IR 8547 deprecates EdDSA after 2030.", true
		}
	case kindCertSHA1:
		if b.cert != nil {
			switch b.cert.SignatureAlgorithm {
			case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
				return "Certificate signed with SHA-1; classically broken algorithm.", true
			}
		}
	case kindCertExpiry2030:
		if b.cert != nil && b.cert.NotAfter.After(time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)) && isClassicalSignature(b.cert.SignatureAlgorithm) {
			return fmt.Sprintf("Classical certificate valid until %s, beyond the 2030 deprecation date.", b.cert.NotAfter.Format("2006-01-02")), true
		}
	}
	return "", false
}

func rsaBits(b block) (int, bool) {
	switch key := b.key.(type) {
	case *rsa.PrivateKey:
		return key.N.BitLen(), true
	case *rsa.PublicKey:
		return key.N.BitLen(), true
	}
	if b.cert != nil {
		if pub, ok := b.cert.PublicKey.(*rsa.PublicKey); ok {
			return pub.N.BitLen(), true
		}
	}
	return 0, false
}

func isECDSA(b block) bool {
	switch b.key.(type) {
	case *ecdsa.PrivateKey, *ecdsa.PublicKey:
		return true
	}
	if b.cert != nil {
		_, ok := b.cert.PublicKey.(*ecdsa.PublicKey)
		return ok
	}
	return false
}

func isClassicalSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA,
		x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.DSAWithSHA1, x509.DSAWithSHA256,
		x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.PureEd25519:
		return true
	default:
		return false
	}
}

func isEdDSA(b block) bool {
	switch b.key.(type) {
	case ed25519.PrivateKey:
		return true
	case ed25519.PublicKey:
		return true
	}
	if b.cert != nil {
		if _, ok := b.cert.PublicKey.(ed25519.PublicKey); ok {
			return true
		}
	}
	return false
}

func parseBlocks(content []byte) []block {
	var blocks []block
	rest := content
	offset := 0
	for {
		pemBlock, remaining := pem.Decode(rest)
		if pemBlock == nil {
			break
		}
		consumed := len(rest) - len(remaining)
		b := block{offset: offset, length: consumed}
		switch pemBlock.Type {
		case "CERTIFICATE":
			if cert, err := x509.ParseCertificate(pemBlock.Bytes); err == nil {
				b.cert = cert
			}
		case "RSA PRIVATE KEY":
			if key, err := x509.ParsePKCS1PrivateKey(pemBlock.Bytes); err == nil {
				b.key = key
			}
		case "PRIVATE KEY":
			if key, err := x509.ParsePKCS8PrivateKey(pemBlock.Bytes); err == nil {
				b.key = key
			}
		case "EC PRIVATE KEY":
			if key, err := x509.ParseECPrivateKey(pemBlock.Bytes); err == nil {
				b.key = key
			}
		case "PUBLIC KEY":
			if key, err := x509.ParsePKIXPublicKey(pemBlock.Bytes); err == nil {
				b.key = key
			}
		}
		if b.cert != nil || b.key != nil {
			blocks = append(blocks, b)
		}
		offset += consumed
		rest = remaining
	}
	if len(blocks) == 0 {
		if cert, err := x509.ParseCertificate(content); err == nil {
			blocks = append(blocks, block{offset: 0, length: len(content), cert: cert})
		}
	}
	return blocks
}

func Checks() []check.Check {
	return []check.Check{
		must(check.Metadata{
			ID:          "pki.rsa_small",
			Title:       "RSA key smaller than 3072 bits",
			Description: "The RSA key is smaller than 3072 bits. NIST IR 8547 deprecates RSA after 2030 and prohibits it after 2035, regardless of size; a key smaller than 3072 bits is also weak against classical attacks.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "pki",
			Profiles:    allProfiles,
			Tags:        []string{"rsa", "certificate", "key"},
			Globs:       pkiGlobs,
			Remediation: "Migrate to ML-KEM for key establishment and ML-DSA or SLH-DSA for signatures. Meanwhile, use RSA of at least 3072 bits and plan the retirement.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, kindRSASmall),
		must(check.Metadata{
			ID:          "pki.ecdsa_classical",
			Title:       "Classical ECDSA key",
			Description: "The key uses ECDSA (P-256, P-384 or P-521). NIST IR 8547 deprecates ECDSA after 2030 and prohibits it after 2035. Migration requires ML-DSA or SLH-DSA for signatures.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "pki",
			Profiles:    allProfiles,
			Tags:        []string{"ecdsa", "certificate", "key"},
			Globs:       pkiGlobs,
			Remediation: "Issue ML-DSA or hybrid certificates and keys. Keep ECDSA only with a retirement date and a rotation plan.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, kindECDSA),
		must(check.Metadata{
			ID:          "pki.eddsa_classical",
			Title:       "Ed25519/EdDSA key",
			Description: "The key uses Ed25519 or EdDSA. NIST IR 8547 deprecates EdDSA after 2030 and prohibits it after 2035. OpenSSH 10.6 adds the hybrid ssh-mldsa44-ed25519 signature for SSH.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "pki",
			Profiles:    allProfiles,
			Tags:        []string{"eddsa", "ed25519", "key"},
			Globs:       pkiGlobs,
			Remediation: "Migrate to ML-DSA or a hybrid scheme. For SSH, use ssh-mldsa44-ed25519 with OpenSSH 10.6 or later.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final", "https://www.openssh.com/txt/release-10.6"},
		}, kindEdDSA),
		must(check.Metadata{
			ID:          "pki.cert_sha1",
			Title:       "Certificate signed with SHA-1",
			Description: "The certificate uses SHA-1 in its signature. SHA-1 is classically broken and must not be used in any trust chain.",
			Severity:    check.SeverityCritical,
			Confidence:  check.ConfidenceHigh,
			Family:      "pki",
			Profiles:    allProfiles,
			Tags:        []string{"certificate", "sha1", "legacy"},
			Globs:       pkiGlobs,
			Remediation: "Reissue the certificate with SHA-256 or SHA-384 and remove the SHA-1 chain.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, kindCertSHA1),
		must(check.Metadata{
			ID:          "pki.cert_expiry_2030",
			Title:       "Certificate valid beyond 2030",
			Description: "The certificate remains valid after 2030. If authentication is not migrated first, the organization will keep depending on a classical signature through the NIST deprecation window.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "pki",
			Profiles:    allProfiles,
			Tags:        []string{"certificate", "expiry", "migration"},
			Globs:       pkiGlobs,
			Remediation: "Plan rotation to ML-DSA before 2030 and avoid long-lived certificates that cross the deprecation date.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, kindCertExpiry2030),
	}
}

func must(meta check.Metadata, k kind) check.Check {
	if meta.Confidence == "" {
		meta.Confidence = check.ConfidenceHigh
	}
	if err := check.ValidateMetadata(meta); err != nil {
		panic(err)
	}
	return &certCheck{meta: meta, kind: k}
}
