package algorithm

import "testing"

func occurrence(family Family, status Status, evidence EvidenceKind) Occurrence {
	return Occurrence{
		AlgorithmID:  string(status) + "-" + string(family),
		Family:       family,
		Status:       status,
		EvidenceKind: evidence,
	}
}

func TestEvaluateClassicalKEXIsLevel0(t *testing.T) {
	verdict := Evaluate([]Occurrence{occurrence(FamilyKeyExchange, StatusClassical, EvidenceDirect)})
	if !verdict.Known || verdict.Level != 0 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateHybridKEXWithClassicalSignatureIsLevel1(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusHybrid, EvidenceDirect),
		occurrence(FamilySignature, StatusClassical, EvidenceDirect),
	})
	if !verdict.Known || verdict.Level != 1 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluatePQCKEXAndSignatureIsLevel2(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusHybrid, EvidenceDirect),
		occurrence(FamilySignature, StatusPQC, EvidenceDirect),
	})
	if !verdict.Known || verdict.Level != 2 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateFullPQCIsLevel3(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusPQC, EvidenceDirect),
		occurrence(FamilySignature, StatusPQC, EvidenceDirect),
	})
	if !verdict.Known || verdict.Level != 3 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateDeclaredOnlyIsUnknown(t *testing.T) {
	verdict := Evaluate([]Occurrence{occurrence(FamilySignature, StatusPQC, EvidenceDeclared)})
	if verdict.Known {
		t.Fatalf("declared evidence must not produce a verdict: %+v", verdict)
	}
	if len(verdict.Findings) != 1 {
		t.Fatalf("declared evidence should remain in findings: %+v", verdict)
	}
}

func TestEvaluateHashOnlyIsUnknown(t *testing.T) {
	verdict := Evaluate([]Occurrence{occurrence(FamilyHash, StatusAcceptable, EvidenceDirect)})
	if verdict.Known {
		t.Fatalf("hash-only evidence must remain unknown: %+v", verdict)
	}
}

func TestEvaluateCandidateDoesNotRaiseLevel(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusCandidate, EvidenceDirect),
		occurrence(FamilySignature, StatusPQC, EvidenceDirect),
	})
	if verdict.Known || verdict.Level != 0 {
		t.Fatalf("candidate algorithm must not produce a known level: %+v", verdict)
	}
}

func TestEvaluateIgnoresTestContext(t *testing.T) {
	occurrence := occurrence(FamilySignature, StatusQuantumBroken, EvidenceDirect)
	occurrence.Context = "test"
	verdict := Evaluate([]Occurrence{occurrence})
	if verdict.Known {
		t.Fatalf("test context must not produce a production verdict: %+v", verdict)
	}
}

func TestEvaluatePQCKEXWithClassicalSignatureIsLevel1(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusPQC, EvidenceDirect),
		occurrence(FamilySignature, StatusQuantumBroken, EvidenceDirect),
	})
	if !verdict.Known || verdict.Level != 1 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateHybridWithClassicalFallbackIsNotLevel0(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusHybrid, EvidenceDirect),
		occurrence(FamilyKeyExchange, StatusClassical, EvidenceDirect),
		occurrence(FamilySignature, StatusPQC, EvidenceDirect),
	})
	if !verdict.Known || verdict.Level != 2 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateMixedSignaturesIsLevel2(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKEM, StatusPQC, EvidenceDirect),
		occurrence(FamilySignature, StatusPQC, EvidenceDirect),
		occurrence(FamilySignature, StatusQuantumBroken, EvidenceDirect),
	})
	if !verdict.Known || verdict.Level != 2 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateKEXOnlyIsUnknown(t *testing.T) {
	verdict := Evaluate([]Occurrence{occurrence(FamilyKEM, StatusPQC, EvidenceDirect)})
	if verdict.Known {
		t.Fatalf("KEX without signatures must be unknown: %+v", verdict)
	}
}

func TestEvaluateSignatureOnlyPQCIsUnknown(t *testing.T) {
	verdict := Evaluate([]Occurrence{occurrence(FamilySignature, StatusPQC, EvidenceDirect)})
	if verdict.Known {
		t.Fatalf("PQC signature without KEX must be unknown: %+v", verdict)
	}
}

func TestEvaluateSignatureOnlyClassicalIsLevel0(t *testing.T) {
	verdict := Evaluate([]Occurrence{occurrence(FamilySignature, StatusQuantumBroken, EvidenceDirect)})
	if !verdict.Known || verdict.Level != 0 {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}
}

func TestEvaluateUnknownIsUnknown(t *testing.T) {
	verdict := Evaluate([]Occurrence{
		occurrence(FamilyKeyExchange, StatusUnknown, EvidenceDirect),
		occurrence(FamilySignature, StatusPQC, EvidenceDirect),
	})
	if verdict.Known {
		t.Fatalf("unknown evidence must not produce a known level: %+v", verdict)
	}
}
