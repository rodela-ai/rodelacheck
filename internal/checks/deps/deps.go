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

func Checks() []check.Check {
	return []check.Check{
		common.Pattern(check.Metadata{
			ID:          "deps.go_old",
			Title:       "Go anterior a 1.24",
			Description: "Go 1.24 añadió crypto/mlkem y activó X25519MLKEM768 por defecto en crypto/tls. Un go.mod o una imagen anterior a 1.24 no tiene esa base.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"go", "dependency", "ml-kem"},
			Globs:       manifestGlobs,
			Remediation: "Actualizar a Go 1.24 o posterior. Revisar CurvePreferences y no fijar curvas clásicas en crypto/tls.",
			References:  []string{"https://pkg.go.dev/crypto/mlkem", "https://pkg.go.dev/crypto/tls"},
		}, []check.Pattern{
			{Regex: `(?m)^go\s+1\.(?:[0-9]|1[0-9]|2[0-3])(?:\.\d+)?\s*$`, Message: "go.mod declara Go anterior a 1.24."},
			{Regex: `(?i)\bgolang:1\.(?:[0-9]|1[0-9]|2[0-3])(?:\.\d+)?\b`, Message: "Imagen Go anterior a 1.24."},
			{Regex: `(?i)\bgo-version:\s*['"]?1\.(?:[0-9]|1[0-9]|2[0-3])\b`, Message: "CI fija Go anterior a 1.24."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.openssl_old",
			Title:       "OpenSSL anterior a 3.5",
			Description: "OpenSSL 3.5 es la primera versión LTS con ML-KEM, ML-DSA y SLH-DSA integrados, y con X25519MLKEM768 por defecto en TLS 1.3. OpenSSL 4.x añade más perfiles híbridos.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"openssl", "dependency", "pqc"},
			Globs:       manifestGlobs,
			Remediation: "Actualizar a OpenSSL 3.5 LTS o 4.x. Revisar imágenes base, dependencias embebidas y builds estáticos.",
			References:  []string{"https://openssl-library.org/post/2025-04-08-openssl-35-final-release/"},
		}, []check.Pattern{
			{Regex: `(?i)\bopenssl(?:_|[- ])?(?:1\.[01]|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL anterior a 3.5."},
			{Regex: `(?i)\b(?:libssl|openssl):(?:1\.1|3\.[0-4])(?:\.\d+)?\b`, Message: "Imagen o dependencia OpenSSL anterior a 3.5."},
			{Regex: `(?i)\bopenssl\s*[=<>~^]\s*(?:1\.[01]|3\.[0-4])(?:\.\d+)?\b`, Message: "Requisito de OpenSSL anterior a 3.5."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.gnutls_old",
			Title:       "GnuTLS anterior a 3.8",
			Description: "GnuTLS 3.8 y posteriores incluyen soporte ML-KEM. Las versiones 3.7 y anteriores no ofrecen key exchange post-cuántico.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"gnutls", "dependency", "ml-kem"},
			Globs:       manifestGlobs,
			Remediation: "Actualizar a GnuTLS 3.8 o posterior y verificar que la aplicación no fije grupos clásicos.",
			References:  []string{"https://www.gnutls.org/"},
		}, []check.Pattern{
			{Regex: `(?i)\bgnutls(?:_|[- ])?3\.[0-7](?:\.\d+)?\b`, Message: "GnuTLS anterior a 3.8."},
			{Regex: `(?i)\blibgnutls[=:](?:3\.[0-7])(?:\.\d+)?\b`, Message: "Dependencia libgnutls anterior a 3.8."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.nss_old",
			Title:       "NSS anterior a 3.100",
			Description: "NSS 3.100 y posteriores incorporan ML-KEM. Las versiones 3.99 y anteriores no ofrecen el key exchange híbrido de NIST.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceLow,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"nss", "dependency", "ml-kem"},
			Globs:       manifestGlobs,
			Remediation: "Actualizar NSS a 3.100 o posterior y revisar las aplicaciones que lo embeben, como Firefox o servidores TLS.",
			References:  []string{"https://firefox-source-docs.mozilla.org/security/nss/index.html"},
		}, []check.Pattern{
			{Regex: `(?i)\bnss(?:_|[- ])?3\.(?:[0-9]{1,2})\b`, Message: "NSS anterior a 3.100."},
			{Regex: `(?i)\blibnss3[=:](?:3\.(?:[0-9]{1,2}))\b`, Message: "libnss3 anterior a 3.100."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.java_old",
			Title:       "Java anterior a 25",
			Description: "Java 24 incorporó ML-KEM y Java 25 LTS amplía el soporte PQC. Las versiones 8, 11, 17 y 21 no tienen la misma base criptográfica.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"java", "dependency", "pqc"},
			Globs:       manifestGlobs,
			Remediation: "Planificar Java 25 LTS o posterior y revisar los providers JCA. No fijar algoritmos clásicos en TLS ni en firmas.",
			References:  []string{"https://openjdk.org/"},
		}, []check.Pattern{
			{Regex: `(?i)\b(?:openjdk|java|jdk)(?:_|[- ])?(?:8|11|17|21)(?:[._-]\d+)?\b`, Message: "Java anterior a 25."},
			{Regex: `(?i)\b(?:openjdk|java|jdk)(?:_|[- ])?1\.8\b`, Message: "Java 1.8 anterior a 25."},
			{Regex: `(?i)\b(?:FROM|image:)\s*[^\n]*\b(?:openjdk|java):(?:8|11|17|21)\b`, Message: "Imagen Java anterior a 25."},
			{Regex: `(?i)\b(?:FROM|image:)\s*[^\n]*\b(?:openjdk|java):1\.8\b`, Message: "Imagen Java 1.8 anterior a 25."},
		}),
		common.Pattern(check.Metadata{
			ID:          "deps.node_old",
			Title:       "Node.js anterior a 24",
			Description: "Node.js 24 incorpora una base OpenSSL más reciente con ML-KEM. Las versiones 23 y anteriores pueden quedarse en OpenSSL 3.0 o 3.2 sin PQC integrado.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceLow,
			Family:      "deps",
			Profiles:    allProfiles,
			Tags:        []string{"nodejs", "dependency", "openssl"},
			Globs:       manifestGlobs,
			Remediation: "Actualizar a Node.js 24 LTS o posterior, o usar una imagen con OpenSSL 3.5 o 4.x. Revisar las dependencias nativas.",
			References:  []string{"https://nodejs.org/en/about/previous-releases"},
		}, []check.Pattern{
			{Regex: `(?i)\bnode(?:_|[- ])?(?:1[0-9]|2[0-3])(?:\.\d+)?\b`, Message: "Node.js anterior a 24."},
			{Regex: `(?i)\bnode:(?:1[0-9]|2[0-3])(?:\.\d+)?\b`, Message: "Imagen Node.js anterior a 24."},
			{Regex: `(?i)\bnodejs:(?:1[0-9]|2[0-3])(?:\.\d+)?\b`, Message: "Imagen nodejs anterior a 24."},
		}),
	}
}
