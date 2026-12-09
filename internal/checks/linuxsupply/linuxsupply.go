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
			Title:       "RPM signature without RPMv6/ML-DSA",
			Description: "The signing flow uses rpmsign without RPMv6 or ML-DSA. RHEL 10.1 already signs RPMs with a hybrid ML-DSA-87+Ed448 key; flows that only use RSA or EdDSA remain classical.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"rpm", "package-signing", "ml-dsa"},
			Globs:       supplyGlobs,
			Remediation: "Migrate to RPMv6 with a hybrid ML-DSA-87+Ed448 signature and keep the classical signature only for compatibility. Verify that the RPM client validates both signatures.",
			References:  []string{"https://www.redhat.com/en/blog/whats-new-post-quantum-cryptography-rhel-101"},
		}, `(?i)\brpmsign\b`, []string{"rpmv6", "mldsa"}, "rpmsign without RPMv6 or ML-DSA."),
		common.Pattern(check.Metadata{
			ID:          "linux.deb_apt_pqc_gap",
			Title:       "APT repository without a verified PQC path",
			Description: "The repository uses apt-ftparchive, reprepro or aptly for APT metadata. Debian 13 verifies with Sequoia/sqv over nettle, which does not support PQC by default; Ubuntu switched to OpenSSL. Repository signing remains classical.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceMedium,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"apt", "debian", "package-signing"},
			Globs:       supplyGlobs,
			Remediation: "Document that APT signing is classical. Plan Sequoia with the OpenSSL backend and ML-DSA when Debian and Ubuntu support it in a verifiable way.",
			References:  []string{"https://lists.debian.org/debian-devel/2026/12/msg00041.html", "https://www.rfc-editor.org/rfc/rfc9980.html"},
		}, []check.Pattern{
			{Regex: `(?m)^\s*(?:apt-ftparchive|reprepro|aptly)\b`, Message: "APT metadata signed with the current classical chain."},
			{Regex: `(?m)^\s*gpg\s+--(?:detach-sign|clearsign)\b`, Message: "Classical GPG signature for APT metadata."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.arch_openpgp_classical",
			Title:       "PKGBUILD with classical OpenPGP",
			Description: "The PKGBUILD uses validpgpkeys. Arch signs packages with OpenPGP and individual maintainer keys; Signstar centralizes keys but does not add ML-DSA to pacman.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"arch", "pacman", "openpgp"},
			Globs:       []string{"PKGBUILD", "*.pkgbuild"},
			Remediation: "Document the limitation. Prepare the migration to OpenPGP v6 with ML-DSA when pacman and Arch Signstar support it.",
			References:  []string{"https://rfc.archlinux.page/0059-automated-digital-signing-of-os-artifacts", "https://www.rfc-editor.org/rfc/rfc9980.html"},
		}, []check.Pattern{
			{Regex: `(?m)^\s*validpgpkeys=\(`, Message: "validpgpkeys uses classical OpenPGP."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.kernel_module_sig_rsa",
			Title:       "Kernel module signing with RSA/ECDSA",
			Description: "The kernel is configured to sign modules with RSA or ECDSA. Linux 7.0 added ML-DSA for module signatures in X.509 and PKCS#7; the configuration must migrate to MODULE_SIG_KEY_TYPE_MLDSA_*. This check only detects explicit values; a fragment without the option is not interpreted as RSA.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"kernel", "module-signing", "ml-dsa"},
			Globs:       []string{".config", "*.config", "config-*", "*.fragment", "arch/*/configs/*"},
			Remediation: "Generate an ML-DSA-65 or ML-DSA-87 key, set MODULE_SIG_KEY_TYPE_MLDSA_65/87 and verify the X.509 chain. Keep a classical signature only during the transition.",
			References:  []string{"https://kernel.org/doc/html/latest/admin-guide/module-signing.html"},
		}, []check.Pattern{
			{Regex: `(?m)^CONFIG_MODULE_SIG_KEY_TYPE_(?:RSA|ECDSA)=y\s*$`, Message: "Kernel module signing with RSA or ECDSA."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.kernel_module_sig_not_forced",
			Title:       "Kernel module signing not enforced",
			Description: "CONFIG_MODULE_SIG_FORCE is not enabled. The kernel allows unsigned modules or modules signed with an unknown key, weakening the trust chain even when PQC signatures are available. This check only detects explicit values; a fragment without the option is not interpreted as disabled.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"kernel", "module-signing", "secure-boot"},
			Globs:       []string{".config", "*.config", "config-*", "*.fragment", "arch/*/configs/*"},
			Remediation: "Enable CONFIG_MODULE_SIG_FORCE=y on systems that require strict integrity and verify that all required modules are signed.",
			References:  []string{"https://kernel.org/doc/html/latest/admin-guide/module-signing.html"},
		}, []check.Pattern{
			{Regex: `(?m)^# CONFIG_MODULE_SIG_FORCE is not set\s*$`, Message: "CONFIG_MODULE_SIG_FORCE disabled."},
			{Regex: `(?m)^CONFIG_MODULE_SIG_FORCE=n\s*$`, Message: "CONFIG_MODULE_SIG_FORCE=n."},
		}),
		common.Pattern(check.Metadata{
			ID:          "linux.ima_evm_classical",
			Title:       "IMA/EVM with SHA-1",
			Description: "IMA/EVM configuration uses SHA-1. Linux 7.2 added ML-DSA for IMA and EVM; a SHA-1 base is not acceptable for long-term integrity.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"kernel", "ima", "evm", "ml-dsa"},
			Globs:       []string{".config", "*.config", "config-*", "*.fragment", "arch/*/configs/*"},
			Remediation: "Migrate IMA/EVM to SHA-256 or SHA-512 and plan ML-DSA signatures with Linux 7.2 or later. Review the appraisal policy.",
			References:  []string{"https://docs.kernel.org/security/ima.html", "https://docs.kernel.org/admin-guide/module-signing.html"},
		}, []check.Pattern{
			{Regex: `(?m)^CONFIG_IMA_DEFAULT_HASH_SHA1=y\s*$`, Message: "IMA uses SHA-1 by default."},
		}),
		common.Line(check.Metadata{
			ID:          "linux.secureboot_classical",
			Title:       "Secure Boot signed without ML-DSA",
			Description: "The Secure Boot flow uses sbsign or sbctl sign without an ML-DSA signature. Microsoft has published the composite MLDSA87-ECDSA-P384-SHA512 profile for UEFI 2.12 and Windows 27H2; Linux needs an equivalent path.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceMedium,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"secure-boot", "uefi", "ml-dsa"},
			Globs:       supplyGlobs,
			Remediation: "Plan UEFI 2.12, multi-signed images and the composite MLDSA87-ECDSA-P384-SHA512 profile. Keep the classical chain only for compatibility.",
			References:  []string{"https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/pqc-uefi-secure-boot-requirements-windows-devices"},
		}, `(?i)\b(?:sbsign|sbctl\s+sign)\b`, []string{"mldsa"}, "Secure Boot signed without ML-DSA."),
		common.Line(check.Metadata{
			ID:          "linux.crypto_policy_no_pq",
			Title:       "Crypto policy without PQ subpolicy",
			Description: "The system applies update-crypto-policies with a policy that does not include :PQ. On RHEL 9.7 and later, DEFAULT:PQ enables ML-KEM groups; on RHEL 10.1, the DEFAULT policy already prefers PQC.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "linux-supply",
			Profiles:    allProfiles,
			Tags:        []string{"rhel", "fedora", "crypto-policies", "ml-kem"},
			Globs:       supplyGlobs,
			Remediation: "Apply DEFAULT:PQ or FUTURE:PQ on RHEL 9.7 and later. On RHEL 10.1 and Fedora, verify that DEFAULT includes PQC and that NO-PQ is not set.",
			References:  []string{"https://docs.fedoraproject.org/en-US/security/cryptography/policies", "https://www.redhat.com/en/blog/whats-new-post-quantum-cryptography-rhel-101"},
		}, `(?i)\bupdate-crypto-policies\s+--set\b`, []string{":pq"}, "Crypto policy without :PQ subpolicy."),
	}
}
