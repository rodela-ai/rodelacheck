package transport

import (
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/common"
)

var allProfiles = []string{"nist", "cnsa2", "ai-resilience", "auth-2029"}

var configGlobs = []string{
	"*.conf", "*.cnf", "*.ini", "*.yaml", "*.yml", "*.toml",
	"Dockerfile", "Dockerfile.*", "*.json",
	"nginx.conf", "httpd.conf", "haproxy.cfg", "Caddyfile",
}

func Checks() []check.Check {
	return []check.Check{
		common.Pattern(check.Metadata{
			ID:          "transport.tls_legacy",
			Title:       "TLS 1.0/1.1 or SSLv3 enabled",
			Description: "The configuration allows TLS versions older than 1.2. Those versions do not offer hybrid post-quantum key exchange and are outside current policies.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "legacy", "pqc"},
			Globs:       configGlobs,
			Remediation: "Require TLS 1.3 and, if compatibility is needed, TLS 1.2 with X25519MLKEM768. Remove TLS 1.0 and TLS 1.1.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, []check.Pattern{
			{Regex: `(?im)^\s*(?:ssl_protocols|SSLProtocol)\b[^\n;]*\b(?:TLSv1(?:\.1)?|SSLv3|SSLv2)(?:[\s;,"']|$)`, Message: "TLS configuration allows obsolete versions."},
			{Regex: `(?im)^\s*(?:MinVersion|min_version)\s*[:=]\s*["']?(?:tls\.VersionTLS1[01]|VersionTLS1[01]|TLS1(?:\.1)?)["']?`, Message: "Minimum TLS version is older than 1.2."},
		}),
		common.Pattern(check.Metadata{
			ID:          "transport.tls12_only",
			Title:       "TLS 1.3 disabled",
			Description: "The configuration pins TLS 1.2 as the only version. TLS 1.3 is required for X25519MLKEM768 hybrid key exchange by default in OpenSSL 3.5 and later.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "tls13", "pqc"},
			Globs:       configGlobs,
			Remediation: "Enable TLS 1.3 and keep TLS 1.2 only as a fallback with hybrid groups.",
			References:  []string{"https://github.com/openssl/openssl/blob/openssl-4.0/NEWS.md"},
		}, []check.Pattern{
			{Regex: `(?im)^\s*ssl_protocols\s+TLSv1\.2\s*;`, Message: "Nginx pins TLS 1.2 without TLS 1.3."},
			{Regex: `(?im)^\s*SSLProtocol\s+-all\s+\+TLSv1\.2\s*$`, Message: "Apache pins TLS 1.2 without TLS 1.3."},
			{Regex: `(?im)^\s*(?:MaxVersion|max_version)\s*[:=]\s*["']?(?:tls\.VersionTLS12|VersionTLS12|TLS1\.2)["']?`, Message: "Maximum TLS version is pinned to 1.2."},
		}),
		common.Pattern(check.Metadata{
			ID:          "transport.static_rsa",
			Title:       "Static RSA key exchange",
			Description: "The configuration allows ciphers with static RSA key exchange. Static RSA has no forward secrecy and is vulnerable to a quantum computer.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "rsa", "key-exchange"},
			Globs:       configGlobs,
			Remediation: "Remove TLS_RSA_* cipher suites and use only ECDHE with X25519MLKEM768 or X25519.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, []check.Pattern{
			{Regex: `(?i)\bTLS_RSA_WITH_[A-Z0-9_]+\b`, Message: "TLS cipher suite with RSA key exchange."},
			{Regex: `(?im)(?:^|[:\s])(?:AES(?:128|256)-(?:GCM-)?SHA(?:256|384)?|DES-CBC3-SHA|RC4-SHA)(?:[:\s;]|$)`, Message: "Classical cipher suite with RSA key exchange."},
		}),
		common.Line(check.Metadata{
			ID:          "transport.groups_no_mlkem",
			Title:       "TLS groups without X25519MLKEM768",
			Description: "The configuration sets an explicit TLS group list and does not include the hybrid X25519MLKEM768 group. OpenSSL 3.5 and later use it by default, but an explicit list can disable it.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "ml-kem", "key-exchange"},
			Globs:       configGlobs,
			Remediation: "Add X25519MLKEM768 at the top of the TLS group list and keep X25519 as a fallback.",
			References:  []string{"https://github.com/openssl/openssl/blob/openssl-4.0/NEWS.md"},
		}, `(?i)^\s*(?:ssl_ecdh_curve\b|ssl_conf_command\s+Curves\b|SSLOpenSSLConfCmd\s+Curves\b|ecdh_curves\s*:|ssl-default-bind-curves\b|CurvePreferences\s*[:=]|["']?curves["']?\s*[:=]|(?:Curves|Groups)\s*=\s*[^\n]*(?:x25519|p-256|p-384|p-521|secp|prime256v1|mlkem|x448))`, []string{"mlkem", "x25519mlkem768"}, "Explicit TLS group list without hybrid ML-KEM."),
		common.Pattern(check.Metadata{
			ID:          "transport.tls_lib_old",
			Title:       "OpenSSL or GnuTLS older than the PQC minimum",
			Description: "The configuration or manifest uses OpenSSL older than 3.5 or GnuTLS older than 3.8, without integrated ML-KEM, ML-DSA and SLH-DSA.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"openssl", "gnutls", "dependencies"},
			Globs:       configGlobs,
			Remediation: "Upgrade to OpenSSL 3.5 LTS or 4.x, or a GnuTLS release with ML-KEM support. Review embedded copies and base images.",
			References:  []string{"https://openssl-library.org/post/2025-04-08-openssl-35-final-release/"},
		}, []check.Pattern{
			{Regex: `(?i)\bOpenSSL(?:\s+|/|:)(?:1\.[01]|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL older than 3.5."},
			{Regex: `(?i)\b(?:libssl|openssl):(?:1\.1|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL image or dependency older than 3.5."},
			{Regex: `(?i)\bgnutls(?:\s+|/|:)(?:3\.[0-7])(?:\.\d+)?\b`, Message: "GnuTLS older than 3.8."},
		}),
	}
}
