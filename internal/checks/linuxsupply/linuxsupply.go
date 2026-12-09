package linuxsupply

import (
	"github.com/rodela-ai/rodelacheck/internal/check"
	"github.com/rodela-ai/rodelacheck/internal/checks/common"
)

var allProfiles = []string{"nist", "cnsa2", "ai-resilience", "auth-2029"}

var supplyGlobs = []string{
	"*.spec", "*.sh", "Makefile", "*.yml", "*.yaml", "Dockerfile", "Dockerfile.*",
	"debian/**", "PKGBUILD", "*.pkgbuild", ".config", "*.config", "config-*", "*.fragment",
}

func Checks() []check.Check {
	return []check.Check{
		common.Line(check.Metadata{
			ID:          "linux.rpm_classical",
			Title:       "Firma RPM sin RPMv6/ML-DSA",
			Description: "El flujo de firma usa rpmsign sin RPMv6 ni ML-DSA. RHEL 10.1 ya firma RPM con una clave híbrida ML-DSA-87+Ed448; los flujos que solo usan RSA o EdDSA siguen siendo clásicos.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"rpm", "package-signing", "ml-dsa"},
			Globs:       supplyGlobs,
			Remediation: "Migrar a RPMv6 con una firma híbrida ML-DSA-87+Ed448 y mantener la firma clásica solo para compatibilidad. Verificar que el cliente RPM valide ambas firmas.",
			References:  []string{"https://www.redhat.com/en/blog/whats-new-post-quantum-cryptography-rhel-101"},
		}, `(?i)\brpmsign\b`, []string{"rpmv6", "mldsa"}, "rpmsign sin RPMv6 ni ML-DSA."),
		common.Pattern(check.Metadata{
			ID:          "linux.deb_apt_pqc_gap",
			Title:       "Repositorio APT sin ruta PQC verificada",
			Description: "El repositorio usa apt-ftparchive, reprepro o aptly para metadatos APT. Debian 13 verifica con Sequoia/sqy sobre nettle, que no soporta PQC por defecto; Ubuntu cambió a OpenSSL. La firma del repo sigue siendo clásica.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"apt", "debian", "package-signing"},
			Globs:       supplyGlobs,
			Remediation: "Documentar que la firma APT es clásica. Planificar Sequoia con backend OpenSSL y ML-DSA cuando Debian y Ubuntu lo soporten de forma verificable.",
			References:  []string{"https://lists.debian.org/debian-devel/2026/12/msg00041.html", "https://www.rfc-editor.org/rfc/rfc9980.html"},
		}, []check.Pattern{
			{Regex: `(?m)^\s*(?:apt-ftparchive|reprepro|aptly)\b`, Message: "Metadatos APT firmados con la cadena clásica actual."},
			{Regex: `(?m)^\s*gpg\s+--(?:detach-sign|clearsign)\b`, Message: "Firma GPG clásica de metadatos APT."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.arch_openpgp_classical",
			Title:       "PKGBUILD con OpenPGP clásico",
			Description: "El PKGBUILD usa validpgpkeys. Arch firma paquetes con OpenPGP y claves individuales de mantenedores; Signstar centraliza claves pero no añade ML-DSA a pacman.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"arch", "pacman", "openpgp"},
			Globs:       []string{"PKGBUILD", "*.pkgbuild"},
			Remediation: "Documentar la limitación. Preparar la migración a firmas OpenPGP v6 con ML-DSA cuando pacman y Arch Signstar lo soporten.",
			References:  []string{"https://rfc.archlinux.page/0059-automated-digital-signing-of-os-artifacts", "https://www.rfc-editor.org/rfc/rfc9980.html"},
		}, []check.Pattern{
			{Regex: `(?m)^\s*validpgpkeys=\(`, Message: "validpgpkeys usa OpenPGP clásico."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.kernel_module_sig_rsa",
			Title:       "Firma de módulos del kernel con RSA/ECDSA",
			Description: "El kernel está configurado para firmar módulos con RSA o ECDSA. Linux 7.0 añadió ML-DSA para firmas de módulos en X.509 y PKCS#7; la configuración debe migrar a MODULE_SIG_KEY_TYPE_MLDSA_*. Solo detecta valores explícitos; un fragmento sin la opción no se interpreta como RSA.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"kernel", "module-signing", "ml-dsa"},
			Globs:       []string{".config", "*.config", "config-*", "*.fragment", "arch/*/configs/*"},
			Remediation: "Generar una clave ML-DSA-65 o ML-DSA-87, configurar MODULE_SIG_KEY_TYPE_MLDSA_65/87 y verificar la cadena X.509. Mantener una firma clásica solo durante la transición.",
			References:  []string{"https://kernel.org/doc/html/latest/admin-guide/module-signing.html"},
		}, []check.Pattern{
			{Regex: `(?m)^CONFIG_MODULE_SIG_KEY_TYPE_(?:RSA|ECDSA)=y\s*$`, Message: "Firma de módulos con RSA o ECDSA."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.kernel_module_sig_not_forced",
			Title:       "Firma de módulos no obligatoria",
			Description: "CONFIG_MODULE_SIG_FORCE no está activo. El kernel permite cargar módulos sin firma o con una clave desconocida, lo que debilita la cadena de confianza incluso si las firmas PQC están disponibles. Solo detecta valores explícitos; un fragmento sin la opción no se interpreta como desactivado.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"kernel", "module-signing", "secure-boot"},
			Globs:       []string{".config", "*.config", "config-*", "*.fragment", "arch/*/configs/*"},
			Remediation: "Activar CONFIG_MODULE_SIG_FORCE=y en sistemas que exijan integridad estricta y verificar que todos los módulos necesarios estén firmados.",
			References:  []string{"https://kernel.org/doc/html/latest/admin-guide/module-signing.html"},
		}, []check.Pattern{
			{Regex: `(?m)^# CONFIG_MODULE_SIG_FORCE is not set\s*$`, Message: "CONFIG_MODULE_SIG_FORCE desactivado."},
			{Regex: `(?m)^CONFIG_MODULE_SIG_FORCE=n\s*$`, Message: "CONFIG_MODULE_SIG_FORCE=n."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.ima_evm_classical",
			Title:       "IMA/EVM con SHA-1",
			Description: "La configuración de IMA/EVM usa SHA-1. Linux 7.2 añadió ML-DSA para IMA y EVM; una base con SHA-1 no es aceptable para integridad a largo plazo.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"kernel", "ima", "evm", "ml-dsa"},
			Globs:       []string{".config", "*.config", "config-*", "*.fragment", "arch/*/configs/*"},
			Remediation: "Migrar IMA/EVM a SHA-256 o SHA-512 y planificar firmas ML-DSA con Linux 7.2 o posterior. Revisar la política de appraisal.",
			References:  []string{"https://docs.kernel.org/security/ima.html", "https://docs.kernel.org/admin-guide/module-signing.html"},
		}, []check.Pattern{
			{Regex: `(?m)^CONFIG_IMA_DEFAULT_HASH_SHA1=y\s*$`, Message: "IMA usa SHA-1 por defecto."},
		}),
		common.Line(check.Metadata{
			ID:          "linux.secureboot_classical",
			Title:       "Secure Boot firmado sin ML-DSA",
			Description: "El flujo de Secure Boot usa sbsign o sbctl sin una firma ML-DSA. Microsoft ya publicó el perfil compuesto MLDSA87-ECDSA-P384-SHA512 para UEFI 2.12 y Windows 27H2; Linux necesita una ruta equivalente.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"secure-boot", "uefi", "ml-dsa"},
			Globs:       supplyGlobs,
			Remediation: "Planificar UEFI 2.12, imágenes multi-firmadas y el perfil compuesto MLDSA87-ECDSA-P384-SHA512. Mantener la cadena clásica solo para compatibilidad.",
			References:  []string{"https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/pqc-uefi-secure-boot-requirements-windows-devices"},
		}, `(?i)\b(?:sbsign|sbctl\s+sign)\b`, []string{"mldsa"}, "Secure Boot firmado sin ML-DSA."),
		common.Line(check.Metadata{
			ID:          "linux.crypto_policy_no_pq",
			Title:       "Política criptográfica sin subpolítica PQ",
			Description: "El sistema aplica update-crypto-policies --set con una política que no incluye :PQ. En RHEL 9.7 y posteriores, DEFAULT:PQ activa los grupos ML-KEM; en RHEL 10.1 la política DEFAULT ya prefiere PQC.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"rhel", "fedora", "crypto-policies", "ml-kem"},
			Globs:       supplyGlobs,
			Remediation: "Aplicar DEFAULT:PQ o FUTURE:PQ en RHEL 9.7 y posteriores. En RHEL 10.1 y Fedora, verificar que DEFAULT incluya PQC y no exista NO-PQ.",
			References:  []string{"https://docs.fedoraproject.org/en-US/security/cryptography/policies", "https://www.redhat.com/en/blog/whats-new-post-quantum-cryptography-rhel-101"},
		}, `(?i)\bupdate-crypto-policies\s+--set\b`, []string{":pq"}, "Política criptográfica sin subpolítica :PQ."),
	}
}
