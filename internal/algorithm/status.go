package algorithm

import "github.com/rodela-ai/rodelacheck/internal/check"

type Family string

const (
	FamilyKEM         Family = "kem"
	FamilySignature   Family = "signature"
	FamilyKeyExchange Family = "key-exchange"
	FamilyHash        Family = "hash"
	FamilySymmetric   Family = "symmetric"
	FamilyProtocol    Family = "protocol"
)

func (f Family) Valid() bool {
	switch f {
	case FamilyKEM, FamilySignature, FamilyKeyExchange, FamilyHash, FamilySymmetric, FamilyProtocol:
		return true
	default:
		return false
	}
}

type Status string

const (
	StatusPQC               Status = "pqc"
	StatusHybrid            Status = "hybrid"
	StatusClassical         Status = "classical"
	StatusQuantumBroken     Status = "quantum-broken"
	StatusClassicallyBroken Status = "classically-broken"
	StatusDeprecated        Status = "deprecated"
	StatusWeakened          Status = "weakened"
	StatusAcceptable        Status = "acceptable"
	StatusCandidate         Status = "candidate"
	StatusUnknown           Status = "unknown"
)

func (s Status) Valid() bool {
	switch s {
	case StatusPQC, StatusHybrid, StatusClassical, StatusQuantumBroken,
		StatusClassicallyBroken, StatusDeprecated, StatusWeakened,
		StatusAcceptable, StatusCandidate, StatusUnknown:
		return true
	default:
		return false
	}
}

// RiskRank maps a status to an increasing risk order used by --fail-on.
func (s Status) RiskRank() int {
	switch s {
	case StatusQuantumBroken, StatusClassicallyBroken:
		return 5
	case StatusClassical, StatusDeprecated:
		return 4
	case StatusWeakened:
		return 3
	case StatusCandidate, StatusUnknown:
		return 2
	case StatusHybrid:
		return 1
	default:
		return 0
	}
}

func (s Status) Severity() check.Severity {
	switch s {
	case StatusQuantumBroken, StatusClassicallyBroken:
		return check.SeverityCritical
	case StatusClassical, StatusDeprecated:
		return check.SeverityHigh
	case StatusWeakened:
		return check.SeverityMedium
	case StatusCandidate, StatusUnknown:
		return check.SeverityLow
	default:
		return check.SeverityInfo
	}
}

type Kind string

const (
	KindCode    Kind = "code"
	KindConfig  Kind = "config"
	KindGateway Kind = "gateway"
	KindText    Kind = "text"
	KindGit     Kind = "git"
)

func (k Kind) Valid() bool {
	switch k {
	case KindCode, KindConfig, KindGateway, KindText, KindGit:
		return true
	default:
		return false
	}
}

type EvidenceKind string

const (
	EvidenceDirect   EvidenceKind = "direct"
	EvidenceDeclared EvidenceKind = "declared"
	EvidenceUnknown  EvidenceKind = "unknown"
)
