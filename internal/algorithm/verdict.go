package algorithm

import (
	"sort"

	"github.com/rodela-ai/rodelacheck/internal/check"
)

type Occurrence struct {
	AlgorithmID   string           `json:"algorithm_id"`
	AlgorithmName string           `json:"algorithm_name"`
	Family        Family           `json:"family"`
	Status        Status           `json:"status"`
	PatternID     string           `json:"pattern_id"`
	Path          string           `json:"path"`
	Line          int              `json:"line,omitempty"`
	Column        int              `json:"column,omitempty"`
	Evidence      string           `json:"evidence,omitempty"`
	Confidence    check.Confidence `json:"confidence"`
	Artifact      Kind             `json:"artifact"`
	Context       string           `json:"context"`
	EvidenceKind  EvidenceKind     `json:"evidence_kind"`
	Message       string           `json:"message"`
	Standard      string           `json:"standard,omitempty"`
	References    []string         `json:"references,omitempty"`
}

type Coverage struct {
	FilesScanned int      `json:"files_scanned"`
	FilesSkipped int      `json:"files_skipped"`
	Kinds        []string `json:"kinds,omitempty"`
	NotEvaluated []string `json:"not_evaluated,omitempty"`
}

type Verdict struct {
	Level    int            `json:"level"`
	Known    bool           `json:"known"`
	Findings []Occurrence   `json:"findings"`
	ByStatus map[Status]int `json:"by_status"`
}

func SortOccurrences(occurrences []Occurrence) {
	sort.SliceStable(occurrences, func(i, j int) bool {
		a, b := occurrences[i], occurrences[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.AlgorithmID != b.AlgorithmID {
			return a.AlgorithmID < b.AlgorithmID
		}
		return a.PatternID < b.PatternID
	})
}

func Evaluate(occurrences []Occurrence) Verdict {
	verdict := Verdict{
		Findings: append([]Occurrence(nil), occurrences...),
		ByStatus: make(map[Status]int),
	}
	for _, occurrence := range occurrences {
		verdict.ByStatus[occurrence.Status]++
	}
	direct := make([]Occurrence, 0, len(occurrences))
	for _, occurrence := range occurrences {
		if occurrence.EvidenceKind == EvidenceDirect && occurrence.Context != "test" {
			direct = append(direct, occurrence)
		}
	}
	if len(direct) == 0 {
		return verdict
	}
	verdict.Known = true

	kexStatus, hasKEX := aggregateKEX(direct)
	sigStatus, hasSig := aggregateSignatures(direct)
	if !hasKEX && !hasSig {
		verdict.Known = false
		return verdict
	}

	if hasKEX {
		switch kexStatus {
		case statusClassical:
			verdict.Level = 0
			return verdict
		case statusHybrid:
			if !hasSig {
				verdict.Level = 1
				return verdict
			}
			if sigStatus == statusPQC || sigStatus == statusHybrid {
				verdict.Level = 2
			} else {
				verdict.Level = 1
			}
			return verdict
		case statusPQC:
			if !hasSig {
				verdict.Level = 2
				return verdict
			}
			switch sigStatus {
			case statusPQC:
				verdict.Level = 3
			case statusHybrid:
				verdict.Level = 2
			default:
				verdict.Level = 1
			}
			return verdict
		}
	}
	if hasSig {
		if sigStatus == statusPQC {
			verdict.Level = 2
		} else {
			verdict.Level = 0
		}
	}
	return verdict
}

type aggregateStatus int

const (
	statusUnknown aggregateStatus = iota
	statusClassical
	statusHybrid
	statusPQC
)

func aggregateKEX(occurrences []Occurrence) (aggregateStatus, bool) {
	result := statusPQC
	found := false
	for _, occurrence := range occurrences {
		if occurrence.Family != FamilyKEM && occurrence.Family != FamilyKeyExchange {
			continue
		}
		found = true
		switch occurrence.Status {
		case StatusPQC:
			if result == statusUnknown {
				result = statusPQC
			}
		case StatusHybrid:
			if result == statusPQC {
				result = statusHybrid
			}
		default:
			result = statusClassical
		}
	}
	return result, found
}

func aggregateSignatures(occurrences []Occurrence) (aggregateStatus, bool) {
	result := statusPQC
	found := false
	for _, occurrence := range occurrences {
		if occurrence.Family != FamilySignature {
			continue
		}
		found = true
		switch occurrence.Status {
		case StatusPQC:
			if result == statusUnknown {
				result = statusPQC
			}
		case StatusHybrid:
			if result == statusPQC {
				result = statusHybrid
			}
		default:
			result = statusClassical
		}
	}
	return result, found
}
