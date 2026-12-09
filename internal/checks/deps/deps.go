package deps

import (
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/common"
)

var allProfiles = []string{"nist", "cnsa2", "ai-resilience"}

var manifestGlobs = []string{
	"go.mod", "go.sum", "Dockerfile", "Dockerfile.*", "*.yml", "*.yaml",
	"*.toml", "*.json", "*.lock", "*.txt", "*.xml", "*.gradle", "*.kts",
	"*.mod", "Makefile", "*.sh",
}

var nodeGlobs = []string{
	"Dockerfile", "Dockerfile.*", "*.yml", "*.yaml",
	"*.sh", "Makefile", ".nvmrc", "*.nvmrc",
}

func Checks() []check.Check {
	return []check.Check{
		common.Pattern(check.Metadata{
			ID:          "deps.go_old",
			Title:       "Go older than 1.24",
			Description: "Go 1.24 added crypto/mlkem and enabled X25519MLKEM768 by default in crypto/tls. A go.mod or image older than 1.24 does not have that base.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"go", "dependency", "ml-kem"},
			Globs:       manifestGlobs,
			Remediation: "Upgrade to Go 1.24 or later. Review CurvePreferences and do not pin classical curves in crypto/tls.",
			References:  []string{"https://pkg.go.dev/crypto/mlkem", "https://pkg.go.dev/crypto/tls"},
		}, []check.Pattern{
			{Regex: `(?m)^go\s+1\.(?:[0-9]|1[0-9]|2[0-3])(?:\.\d+)?\s*$`, Message: "go.mod declares Go older than 1.24."},
			{Regex: `(?i)\bgolang:1\.(?:[0-9]|1[0-9]|2[0-3])(?:\.\d+)?\b`, Message: "Go image older than 1.24."},
			{Regex: `(?i)\bgo-version:\s*['"]?1\.(?:[0-9]|1[0-9]|2[0-3])\b`, Message: "CI pins Go older than 1.24."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.openssl_old",
			Title:       "OpenSSL older than 3.5",
			Description: "OpenSSL 3.5 is the first LTS release with integrated ML-KEM, ML-DSA and SLH-DSA, and with X25519MLKEM768 by default in TLS 1.3. OpenSSL 4.x adds more hybrid profiles.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"openssl", "dependency", "pqc"},
			Globs:       manifestGlobs,
			Remediation: "Upgrade to OpenSSL 3.5 LTS or 4.x. Review base images, embedded dependencies and static builds.",
			References:  []string{"https://openssl-library.org/post/2025-04-08-openssl-35-final-release/"},
		}, []check.Pattern{
			{Regex: `(?i)\bopenssl(?:_|[- ])?(?:1\.[01]|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL older than 3.5."},
			{Regex: `(?i)\b(?:libssl|openssl):(?:1\.1|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL image or dependency older than 3.5."},
			{Regex: `(?i)\bopenssl\s*[=<>~^]\s*(?:1\.[01]|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL requirement older than 3.5."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.gnutls_old",
			Title:       "GnuTLS older than 3.8",
			Description: "GnuTLS 3.8 and later include ML-KEM support. Version 3.7 and earlier do not offer post-quantum key exchange.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"gnutls", "dependency", "ml-kem"},
			Globs:       manifestGlobs,
			Remediation: "Upgrade to GnuTLS 3.8 or later and verify that the application does not pin classical groups.",
			References:  []string{"https://www.gnutls.org/"},
		}, []check.Pattern{
			{Regex: `(?i)\bgnutls(?:_|[- ])?3\.[0-7](?:\.\d+)?\b`, Message: "GnuTLS older than 3.8."},
			{Regex: `(?i)\blibgnutls[=:](?:3\.[0-7])(?:\.\d+)?\b`, Message: "libgnutls dependency older than 3.8."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.nss_old",
			Title:       "NSS older than 3.100",
			Description: "NSS 3.100 and later include ML-KEM. Version 3.99 and earlier do not offer the NIST hybrid key exchange.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceLow,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"nss", "dependency", "ml-kem"},
			Globs:       manifestGlobs,
			Remediation: "Upgrade NSS to 3.100 or later and review applications that embed it, such as Firefox or TLS servers.",
			References:  []string{"https://firefox-source-docs.mozilla.org/security/nss/index.html"},
		}, []check.Pattern{
			{Regex: `(?i)\bnss(?:_|[- ])?3\.(?:[0-9]{1,2})\b`, Message: "NSS older than 3.100."},
			{Regex: `(?i)\blibnss3[=:](?:3\.(?:[0-9]{1,2}))\b`, Message: "libnss3 older than 3.100."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.java_old",
			Title:       "Java older than 25",
			Description: "Java 24 added ML-KEM and Java 25 LTS expands PQC support. Versions 8, 11, 17 and 21 do not have the same cryptographic base.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"java", "dependency", "pqc"},
			Globs:       manifestGlobs,
			Remediation: "Plan for Java 25 LTS or later and review JCA providers. Do not pin classical algorithms in TLS or signatures.",
			References:  []string{"https://openjdk.org/"},
		}, []check.Pattern{
			{Regex: `(?im)^\s*FROM\s+(?:--platform=\S+\s+)?[^ \t"\r\n]*(?:openjdk|java|temurin|corretto|zulu)[^ \t"\r\n]*:(?:1\.8|8|11|17|21)(?:[._-]\d+)*(?:[-@ \t]|$)`, Message: "Java image older than 25."},
			{Regex: `(?im)^\s*FROM\s+[^\n]*\b(?:temurin|openjdk|java|jdk)[-_.](?:1\.8|8|11|17|21)(?:[._-]\d+)?(?:[-@ \t]|$)`, Message: "Java image tag older than 25."},
			{Regex: `(?im)^\s*image\s*:\s*['"]?[^ \t"\r\n]*(?:openjdk|java|temurin|corretto|zulu)[^ \t"\r\n]*:(?:1\.8|8|11|17|21)(?:[._-]\d+)*(?:[-@ \t"']|$)`, Message: "Java image older than 25."},
			{Regex: `(?im)^\s*java-version\s*:\s*['"]?(?:1\.8|8|11|17|21)(?:[._-]\d+)?\b`, Message: "CI Java version older than 25."},
			{Regex: `(?im)^\s*(?:JAVA_VERSION|JDK_VERSION)\s*[:=]\s*['"]?(?:1\.8|8|11|17|21)\b`, Message: "Java version older than 25."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.node_old",
			Title:       "Node.js older than 24",
			Description: "Node.js 24 includes a newer OpenSSL base with ML-KEM. Versions 23 and earlier may stay on OpenSSL 3.0 or 3.2 without integrated PQC.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceLow,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"nodejs", "dependency", "openssl"},
			Globs:       nodeGlobs,
			Remediation: "Upgrade to Node.js 24 LTS or later, or use an image with OpenSSL 3.5 or 4.x. Review native dependencies.",
			References:  []string{"https://nodejs.org/en/about/previous-releases"},
		}, []check.Pattern{
			{Regex: `(?im)^\s*FROM\s+(?:--platform=\S+\s+)?[^ \t"\r\n]*(?:node|nodejs)[^ \t"\r\n]*:(?:1[0-9]|2[0-3])(?:\.\d+)*(?:[-@ \t]|$)`, Message: "Node.js image older than 24."},
			{Regex: `(?im)^\s*image\s*:\s*['"]?[^ \t"\r\n]*(?:node|nodejs)[^ \t"\r\n]*:(?:1[0-9]|2[0-3])(?:\.\d+)*(?:[-@ \t"']|$)`, Message: "Node.js image older than 24."},
			{Regex: `(?im)^\s*node-version\s*:\s*['"]?(?:1[0-9]|2[0-3])(?:\.\d+)*\b`, Message: "CI Node.js version older than 24."},
			{Regex: `(?im)^\s*(?:ENV|ARG)\s+NODE_VERSION\s*=\s*['"]?(?:1[0-9]|2[0-3])\b`, Message: "Node.js version older than 24."},
			{Regex: `(?im)^\s*(?:NODE_VERSION|node_version)\s*[:=]\s*['"]?(?:1[0-9]|2[0-3])\b`, Message: "Node.js version older than 24."},
			{Regex: `(?m)^\s*v?(?:1[0-9]|2[0-3])(?:\.\d+)*\s*$`, PathRegex: `(?:^|/)[^/]*\.nvmrc$`, Message: "Node.js version older than 24."},
		}),
	}
}
