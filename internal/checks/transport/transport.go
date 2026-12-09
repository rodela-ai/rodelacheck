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
			Title:       "TLS 1.0/1.1 o SSLv3 habilitado",
			Description: "La configuración permite versiones de TLS anteriores a TLS 1.2, que no ofrecen key exchange híbrido PQC y quedan fuera de las políticas actuales.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "legacy", "pqc"},
			Globs:       configGlobs,
			Remediation: "Exigir TLS 1.3 y, si hace falta compatibilidad, TLS 1.2 con grupos híbridos X25519MLKEM768. Retirar TLS 1.0 y TLS 1.1.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, []check.Pattern{
			{Regex: `(?i)\b(?:ssl_protocols|SSLProtocol)\b[^\n;]*\b(?:TLSv1(?:\.1)?|SSLv3|SSLv2)(?:[\s;,"']|$)`, Message: "Configuración TLS permite versiones obsoletas."},
			{Regex: `(?i)\b(?:MinVersion|min_version)\s*[:=]\s*["']?(?:tls\.VersionTLS1[01]|VersionTLS1[01]|TLS1(?:\.1)?)["']?`, Message: "Versión mínima de TLS anterior a 1.2."},
			{Regex: `(?i)\bTLSv1(?:\.1)?(?:[\s;,"']|$)`, Message: "Referencia a TLS 1.0/1.1 en configuración."},
		}),
		common.Pattern(check.Metadata{
			ID:          "transport.tls12_only",
			Title:       "TLS 1.3 deshabilitado",
			Description: "La configuración fija TLS 1.2 como única versión. TLS 1.3 es necesario para el key exchange híbrido X25519MLKEM768 por defecto en OpenSSL 3.5 y posteriores.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "tls13", "pqc"},
			Globs:       configGlobs,
			Remediation: "Habilitar TLS 1.3 y mantener TLS 1.2 solo como fallback con grupos híbridos.",
			References:  []string{"https://github.com/openssl/openssl/blob/openssl-4.0/NEWS.md"},
		}, []check.Pattern{
			{Regex: `(?i)\bssl_protocols\s+TLSv1\.2\s*;`, Message: "Nginx fija TLS 1.2 sin TLS 1.3."},
			{Regex: `(?im)\bSSLProtocol\s+-all\s+\+TLSv1\.2\s*$`, Message: "Apache fija TLS 1.2 sin TLS 1.3."},
			{Regex: `(?i)\b(?:MaxVersion|max_version)\s*[:=]\s*["']?(?:tls\.VersionTLS12|VersionTLS12|TLS1\.2)["']?`, Message: "Versión máxima de TLS fijada a 1.2."},
		}),
		common.Pattern(check.Metadata{
			ID:          "transport.static_rsa",
			Title:       "Key exchange RSA estático",
			Description: "La configuración permite cifrados con intercambio de clave RSA estático. RSA key exchange no ofrece forward secrecy y es vulnerable a un computador cuántico.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "rsa", "key-exchange"},
			Globs:       configGlobs,
			Remediation: "Retirar cipher suites TLS_RSA_* y usar solo ECDHE con X25519MLKEM768 o X25519.",
			References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
		}, []check.Pattern{
			{Regex: `(?i)\bTLS_RSA_WITH_[A-Z0-9_]+\b`, Message: "Cipher suite TLS con RSA key exchange."},
			{Regex: `(?im)(?:^|[:\s])(?:AES(?:128|256)-(?:GCM-)?SHA(?:256|384)?|DES-CBC3-SHA|RC4-SHA)(?:[:\s;]|$)`, Message: "Cipher suite clásica con RSA key exchange."},
		}),
		common.Line(check.Metadata{
			ID:          "transport.groups_no_mlkem",
			Title:       "Grupos TLS sin X25519MLKEM768",
			Description: "La configuración fija la lista de grupos TLS y no incluye el grupo híbrido X25519MLKEM768. OpenSSL 3.5 y posteriores lo usan por defecto, pero una lista explícita puede desactivarlo.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"tls", "ml-kem", "key-exchange"},
			Globs:       configGlobs,
			Remediation: "Añadir X25519MLKEM768 al principio de la lista de grupos TLS y mantener X25519 como fallback.",
			References:  []string{"https://github.com/openssl/openssl/blob/openssl-4.0/NEWS.md"},
		}, `(?i)\b(?:ssl_ecdh_curve|Curves|Groups|CurvePreferences)\b`, []string{"mlkem", "x25519mlkem768"}, "Lista explícita de grupos TLS sin ML-KEM híbrido."),
		common.Pattern(check.Metadata{
			ID:          "transport.tls_lib_old",
			Title:       "OpenSSL o GnuTLS anterior al mínimo PQC",
			Description: "La configuración o el manifiesto usa una versión de OpenSSL anterior a 3.5 o de GnuTLS anterior a 3.8, sin ML-KEM, ML-DSA y SLH-DSA integrados.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "transport",
			Profiles:    allProfiles,
			Tags:        []string{"openssl", "gnutls", "dependencies"},
			Globs:       configGlobs,
			Remediation: "Actualizar a OpenSSL 3.5 LTS o 4.x, o a GnuTLS con soporte ML-KEM. Revisar las copias embebidas y las imágenes base.",
			References:  []string{"https://openssl-library.org/post/2025-04-08-openssl-35-final-release/"},
		}, []check.Pattern{
			{Regex: `(?i)\bOpenSSL(?:\s+|/|:)(?:1\.[01]|3\.[0-4])(?:\.\d+)?\b`, Message: "OpenSSL anterior a 3.5."},
			{Regex: `(?i)\b(?:libssl|openssl):(?:1\.1|3\.[0-4])(?:\.\d+)?\b`, Message: "Imagen o dependencia OpenSSL anterior a 3.5."},
			{Regex: `(?i)\bgnutls(?:\s+|/|:)(?:3\.[0-7])(?:\.\d+)?\b`, Message: "GnuTLS anterior a 3.8."},
		}),
	}
}
