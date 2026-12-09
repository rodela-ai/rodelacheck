package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

type cbomDocument struct {
	BOMFormat   string          `json:"bomFormat"`
	SpecVersion string          `json:"specVersion"`
	Version     int             `json:"version"`
	Metadata    cbomMetadata    `json:"metadata"`
	Components  []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Tools []cbomTool `json:"tools,omitempty"`
}

type cbomTool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type cbomComponent struct {
	Type             string               `json:"type"`
	BOMRef           string               `json:"bom-ref"`
	Name             string               `json:"name"`
	CryptoProperties cbomCryptoProperties `json:"cryptoProperties"`
	Evidence         *cbomEvidence        `json:"evidence,omitempty"`
}

type cbomCryptoProperties struct {
	AssetType           string                  `json:"assetType"`
	AlgorithmProperties cbomAlgorithmProperties `json:"algorithmProperties"`
}

type cbomAlgorithmProperties struct {
	AlgorithmFamily          string `json:"algorithmFamily"`
	Primitive                string `json:"primitive"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel,omitempty"`
}

type cbomEvidence struct {
	Occurrences []cbomOccurrence `json:"occurrences,omitempty"`
}

type cbomOccurrence struct {
	Location string `json:"location"`
}

func WriteCBOM(w io.Writer, report Report) error {
	components := make([]cbomComponent, 0, len(report.Inventory))
	for _, algorithmInfo := range report.Inventory {
		component := cbomComponent{
			Type:   "cryptographic-asset",
			BOMRef: "algorithm:" + algorithmInfo.ID,
			Name:   algorithmInfo.Name,
			CryptoProperties: cbomCryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: cbomAlgorithmProperties{
					AlgorithmFamily:          algorithmInfo.Name,
					Primitive:                cbomPrimitive(algorithmInfo.Family),
					NISTQuantumSecurityLevel: cbomSecurityLevel(algorithmInfo.Status),
				},
			},
		}
		var occurrences []cbomOccurrence
		for _, occurrence := range report.Occurrences {
			if occurrence.AlgorithmID != algorithmInfo.ID {
				continue
			}
			occurrences = append(occurrences, cbomOccurrence{Location: occurrenceLocation(occurrence)})
		}
		if len(occurrences) > 0 {
			component.Evidence = &cbomEvidence{Occurrences: occurrences}
		}
		components = append(components, component)
	}
	document := cbomDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.7",
		Version:     1,
		Metadata: cbomMetadata{Tools: []cbomTool{{
			Vendor:  "Rodela.ai",
			Name:    report.Tool,
			Version: report.Version,
		}}},
		Components: components,
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(document)
}

func cbomPrimitive(family algorithm.Family) string {
	switch family {
	case algorithm.FamilyKEM:
		return "kem"
	case algorithm.FamilySignature:
		return "signature"
	case algorithm.FamilyKeyExchange:
		return "key-agreement"
	case algorithm.FamilyHash:
		return "hash"
	case algorithm.FamilySymmetric:
		return "block-cipher"
	case algorithm.FamilyProtocol:
		return "protocol"
	default:
		return strings.ToLower(string(family))
	}
}

func cbomSecurityLevel(status algorithm.Status) int {
	switch status {
	case algorithm.StatusPQC:
		return 3
	case algorithm.StatusHybrid:
		return 1
	default:
		return 0
	}
}

func (d cbomDocument) String() string {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Sprintf("cbom: %v", err)
	}
	return string(data)
}
