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
			Title:       "OpenSSH older than 10.0",
			Description: "OpenSSH 9.x and earlier do not enable mlkem768x25519-sha256 as the default key exchange. OpenSSH 10.0 does; 10.6 adds hybrid ML-DSA-44+Ed25519 signatures.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "openssh", "ml-kem"},
			Globs:       sshGlobs,
			Remediation: "Upgrade to OpenSSH 10.0 or later. For host and user signatures, plan for OpenSSH 10.6 or later.",
			References:  []string{"https://www.openssh.com/pq.html", "https://www.openssh.com/txt/release-10.6"},
		}, []check.Pattern{
			{Regex: `(?i)\bOpenSSH[_ ](?:[0-9]\.[0-9]|9\.[0-9])\b`, Message: "OpenSSH version older than 10.0."},
			{Regex: `(?i)\bopenssh-server[=:](?:[0-9]\.|9\.)`, Message: "OpenSSH package older than 10.0."},
		}),
		common.Line(check.Metadata{
			ID:          "ssh.kex_no_mlkem",
			Title:       "KexAlgorithms without ML-KEM",
			Description: "The configuration sets KexAlgorithms and does not include mlkem768x25519-sha256 or sntrup761x25519-sha512. An explicit list can disable post-quantum key exchange.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "kex", "ml-kem"},
			Globs:       sshGlobs,
			Remediation: "Put mlkem768x25519-sha256 at the top of KexAlgorithms and keep sntrup761x25519-sha512 as a fallback.",
			References:  []string{"https://www.openssh.com/pq.html"},
		}, `(?i)^\s*KexAlgorithms\b`, []string{"mlkem", "sntrup"}, "Explicit KexAlgorithms without ML-KEM or sntrup761."),
		common.Line(check.Metadata{
			ID:          "ssh.hostkey_no_mldsa",
			Title:       "HostKeyAlgorithms without ML-DSA",
			Description: "The configuration sets HostKeyAlgorithms and does not include ssh-mldsa44-ed25519. Host keys remain classical and are vulnerable to forged signatures from a quantum computer.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "hostkey", "ml-dsa"},
			Globs:       sshGlobs,
			Remediation: "Add ssh-mldsa44-ed25519 to HostKeyAlgorithms and generate hybrid host keys with OpenSSH 10.6 or later.",
			References:  []string{"https://www.openssh.com/txt/release-10.6"},
		}, `(?i)^\s*HostKeyAlgorithms\b`, []string{"mldsa"}, "Explicit HostKeyAlgorithms without ML-DSA."),
		common.Line(check.Metadata{
			ID:          "ssh.casig_no_mldsa",
			Title:       "CASignatureAlgorithms without ML-DSA",
			Description: "The configuration sets CASignatureAlgorithms and does not include ML-DSA. SSH certificate authority signatures remain classical.",
			Severity:    check.SeverityHigh,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "ca", "ml-dsa"},
			Globs:       sshGlobs,
			Remediation: "Plan an SSH CA with ML-DSA and add the hybrid algorithm to CASignatureAlgorithms before removing classical signatures.",
			References:  []string{"https://www.openssh.com/txt/release-10.6"},
		}, `(?i)^\s*CASignatureAlgorithms\b`, []string{"mldsa"}, "Explicit CASignatureAlgorithms without ML-DSA."),
		common.Pattern(check.Metadata{
			ID:          "ssh.warnweak_disabled",
			Title:       "WarnWeakCrypto disabled",
			Description: "WarnWeakCrypto is disabled or limited to no-pq-kex. OpenSSH 10.6 added the option to the server and enables it by default; disabling it hides the classical fallback.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "warning", "pqc"},
			Globs:       sshGlobs,
			Remediation: "Leave WarnWeakCrypto at its default or enable it. In OpenSSH 10.6 or later, the server warns when the client does not use post-quantum key exchange.",
			References:  []string{"https://www.openssh.com/pq.html"},
		}, []check.Pattern{
			{Regex: `(?im)^\s*WarnWeakCrypto\s+(?:no|off|no-pq-kex)\b`, Message: "WarnWeakCrypto disables the non-PQC connection warning."},
		}),
		common.Pattern(check.Metadata{
			ID:          "ssh.user_keys_classical",
			Title:       "Classical SSH key",
			Description: "The file contains ssh-rsa, ssh-ed25519 or ecdsa-sha2 keys, either user or host keys. Those signatures are vulnerable to a quantum computer; OpenSSH 10.6 adds the hybrid ssh-mldsa44-ed25519 option.",
			Severity:    check.SeverityMedium,
			Confidence:  check.ConfidenceHigh,
			Family:      "ssh",
			Profiles:    allProfiles,
			Tags:        []string{"ssh", "user-key", "ml-dsa"},
			Globs:       []string{"authorized_keys", "*.pub", "*.keys"},
			Remediation: "Generate hybrid ssh-mldsa44-ed25519 keys with OpenSSH 10.6 or later and remove classical keys when all clients support it.",
			References:  []string{"https://www.openssh.com/txt/release-10.6"},
		}, []check.Pattern{
			{Regex: `(?m)^\s*(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))\s+AAAA`, Message: "Classical SSH public key."},
		}),
	}
}
