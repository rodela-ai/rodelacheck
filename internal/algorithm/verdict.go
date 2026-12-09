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
	Severity      string           `json:"severity"`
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
	Commit        string           `json:"commit,omitempty"`
	CommitSubject string           `json:"commit_subject,omitempty"`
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

type capability struct {
	pqc       bool
	hybrid    bool
	classical bool
	broken    bool
	unknown   bool
}

func (c *capability) observe(status Status) {
	switch status {
	case StatusPQC:
		c.pqc = true
	case StatusHybrid:
		c.hybrid = true
	case StatusQuantumBroken, StatusClassicallyBroken:
		c.broken = true
	case StatusUnknown, StatusCandidate:
		c.unknown = true
	default:
		c.classical = true
	}
}

func (c capability) known() bool {
	return c.pqc || c.hybrid || c.classical || c.broken
}

func (c capability) hasPQC() bool {
	return c.pqc || c.hybrid
}

func (c capability) purePQC() bool {
	return c.pqc && !c.hybrid && !c.classical && !c.broken && !c.unknown
}

func (c capability) hasClassicalFallback() bool {
	return c.classical || c.broken || c.unknown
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

	var kex, sig capability
	hasKEX := false
	hasSig := false
	for _, occurrence := range direct {
		switch occurrence.Family {
		case FamilyKEM, FamilyKeyExchange:
			kex.observe(occurrence.Status)
			hasKEX = true
		case FamilySignature:
			sig.observe(occurrence.Status)
			hasSig = true
		}
	}
	if !hasKEX && !hasSig {
		return verdict
	}
	verdict.Known = true

	switch {
	case hasKEX && !hasSig:
		if !kex.known() {
			verdict.Known = false
			return verdict
		}
		if !kex.hasPQC() {
			verdict.Level = 0
			return verdict
		}
		// A key establishment without any signature evidence is not enough
		// to claim a level that requires both. Keep the result unknown.
		verdict.Known = false
	case !hasKEX && hasSig:
		if !sig.known() {
			verdict.Known = false
			return verdict
		}
		if !sig.hasPQC() {
			verdict.Level = 0
			return verdict
		}
		verdict.Known = false
	case hasKEX && hasSig:
		if !kex.known() || !sig.known() {
			verdict.Known = false
			return verdict
		}
		if !kex.hasPQC() {
			verdict.Level = 0
			return verdict
		}
		if !sig.hasPQC() {
			verdict.Level = 1
			return verdict
		}
		if kex.purePQC() && sig.purePQC() && !kex.hasClassicalFallback() && !sig.hasClassicalFallback() {
			verdict.Level = 3
		} else {
			verdict.Level = 2
		}
	}
	return verdict
}
