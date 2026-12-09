package ssh

import (
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/common"
)

var allProfiles = []string{"nist", "cnsa2", "ai-resilience", "auth-2029"}

var sshGlobs = []string{
	"ssh_config", "sshd_config", "*.ssh_config", "*.sshd_config",
	"authorized_keys", "*.pub", "*.keys", "*.conf", "*.yml", "*.yaml", "*.sh",
}

func Checks() []check.Check {
	return []check.Check{
		common.Pattern(check.Metadata{
			ID:          "ssh.version_old",
			Title:       "OpenSSH anterior a 10.0",
			Description: "OpenSSH 9.x y anteriores no traen mlkem768x25519-sha256 como key exchange por defecto. OpenSSH 10.0 lo hace; 10.6 añade firmas híbridas ML-DSA-44+Ed25519.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "openssh", "ml-kem"},
			Globs:       sshGlobs,
			Remediation: "Actualizar a OpenSSH 10.0 o posterior. Para firmas de host y usuario, planificar OpenSSH 10.6 o posterior.",
			References:  []string{"https://www.openssh.com/pq.html", "https://www.openssh.com/txt/release-10.6"},
		}, []check.Pattern{
			{Regex: `(?i)\bOpenSSH[_ ](?:[0-9]\.[0-9]|9\.[0-9])\b`, Message: "Versión de OpenSSH anterior a 10.0."},
			{Regex: `(?i)\bopenssh-server[=:](?:[0-9]\.|9\.)`, Message: "Paquete OpenSSH anterior a 10.0."},
		}),
		common.Line(check.Metadata{
			ID:          "ssh.kex_no_mlkem",
			Title:       "KexAlgorithms sin ML-KEM",
			Description: "La configuración fija KexAlgorithms y no incluye mlkem768x25519-sha256 ni sntrup761x25519-sha512. Una lista explícita puede desactivar el key exchange post-cuántico.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "kex", "ml-kem"},
			Globs:       sshGlobs,
			Remediation: "Poner mlkem768x25519-sha256 al principio de KexAlgorithms y mantener sntrup761x25519-sha512 como fallback.",
			References:  []string{"https://www.openssh.com/pq.html"},
		}, `(?i)^\s*KexAlgorithms\b`, []string{"mlkem", "sntrup"}, "KexAlgorithms explícito sin ML-KEM ni sntrup761."),
		common.Line(check.Metadata{
			ID:          "ssh.hostkey_no_mldsa",
			Title:       "HostKeyAlgorithms sin ML-DSA",
			Description: "La configuración fija HostKeyAlgorithms y no incluye ssh-mldsa44-ed25519. Las host keys siguen siendo clásicas y son vulnerables a firmas forjadas con un computador cuántico.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "hostkey", "ml-dsa"},
			Globs:       sshGlobs,
			Remediation: "Añadir ssh-mldsa44-ed25519 a HostKeyAlgorithms y generar host keys híbridas con OpenSSH 10.6 o posterior.",
			References:  []string{"https://www.openssh.com/txt/release-10.6"},
		}, `(?i)^\s*HostKeyAlgorithms\b`, []string{"mldsa"}, "HostKeyAlgorithms explícito sin ML-DSA."),
		common.Line(check.Metadata{
			ID:          "ssh.casig_no_mldsa",
			Title:       "CASignatureAlgorithms sin ML-DSA",
			Description: "La configuración fija CASignatureAlgorithms y no incluye ML-DSA. Las firmas de la CA SSH siguen siendo clásicas.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "ca", "ml-dsa"},
			Globs:       sshGlobs,
			Remediation: "Planificar una CA SSH con ML-DSA y añadir el algoritmo híbrido a CASignatureAlgorithms antes de retirar las firmas clásicas.",
			References:  []string{"https://www.openssh.com/txt/release-10.6"},
		}, `(?i)^\s*CASignatureAlgorithms\b`, []string{"mldsa"}, "CASignatureAlgorithms explícito sin ML-DSA."),
		common.Pattern(check.Metadata{
			ID:          "ssh.warnweak_disabled",
			Title:       "WarnWeakCrypto desactivado",
			Description: "WarnWeakCrypto está desactivado o limitado a no-pq-kex. OpenSSH 10.6 añadió la opción al servidor y la activa por defecto; antes solo existía en el cliente. Desactivarlo oculta el fallback clásico.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "warning", "pqc"},
			Globs:       sshGlobs,
			Remediation: "Dejar WarnWeakCrypto en su valor por defecto o activarlo. En OpenSSH 10.6 o posterior, el servidor avisa cuando el cliente no usa key exchange post-cuántico.",
			References:  []string{"https://www.openssh.com/pq.html"},
		}, []check.Pattern{
			{Regex: `(?im)^\s*WarnWeakCrypto\s+(?:no|off|no-pq-kex)\b`, Message: "WarnWeakCrypto desactiva el aviso de conexión no PQC."},
		}),
		common.Pattern(check.Metadata{
			ID:          "ssh.user_keys_classical",
			Title:       "Clave SSH clásica",
			Description: "El archivo contiene claves ssh-rsa, ssh-ed25519 o ecdsa-sha2, de usuario o de host. Esas firmas son vulnerables a un computador cuántico; OpenSSH 10.6 añade la opción híbrida ssh-mldsa44-ed25519.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "user-key", "ml-dsa"},
			Globs:       []string{"authorized_keys", "*.pub", "*.keys"},
			Remediation: "Generar claves híbridas ssh-mldsa44-ed25519 con OpenSSH 10.6 o posterior y retirar las claves clásicas cuando todos los clientes las soporten.",
			References:  []string{"https://www.openssh.com/txt/release-10.6"},
		}, []check.Pattern{
			{Regex: `(?m)^\s*(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))\s+AAAA`, Message: "Clave pública SSH clásica."},
		}),
	}
}
