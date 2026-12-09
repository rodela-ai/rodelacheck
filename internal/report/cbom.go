package report

import (
	"encoding/json"
	"io"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

var cbomFamilies = map[string]string{
	"rsa":               "RSASSA-PSS",
	"ecdsa":             "ECDSA",
	"eddsa":             "EdDSA",
	"dsa":               "DSA",
	"dh":                "FFDH",
	"ecdh":              "ECDH",
	"x25519":            "ECDH",
	"x448":              "ECDH",
	"secp256r1":         "ECDH",
	"secp384r1":         "ECDH",
	"ml-kem":            "ML-KEM",
	"ml-kem-512":        "ML-KEM",
	"ml-kem-768":        "ML-KEM",
	"ml-kem-1024":       "ML-KEM",
	"ml-dsa":            "ML-DSA",
	"ml-dsa-44":         "ML-DSA",
	"ml-dsa-65":         "ML-DSA",
	"ml-dsa-87":         "ML-DSA",
	"slh-dsa":           "SLH-DSA",
	"slh-dsa-128s":      "SLH-DSA",
	"lms":               "LMS",
	"xmss":              "XMSS",
	"md5":               "MD5",
	"sha-1":             "SHA-1",
	"sha-256":           "SHA-2",
	"sha-384":           "SHA-2",
	"sha-512":           "SHA-2",
	"3des":              "3DES",
	"rc4":               "RC4",
	"aes-128-gcm":       "AES",
	"aes-256-gcm":       "AES",
	"chacha20-poly1305": "ChaCha20",
}

type cbomDocument struct {
	BOMFormat   string          `json:"bomFormat"`
	SpecVersion string          `json:"specVersion"`
	Version     int             `json:"version"`
	Metadata    cbomMetadata    `json:"metadata"`
	Components  []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Tools      []cbomTool     `json:"tools,omitempty"`
	Properties []cbomProperty `json:"properties,omitempty"`
}

type cbomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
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
	AlgorithmFamily string `json:"algorithmFamily,omitempty"`
	Primitive       string `json:"primitive"`
}

type cbomEvidence struct {
	Occurrences []cbomOccurrence `json:"occurrences,omitempty"`
}

type cbomOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

func WriteCBOM(w io.Writer, report Report) error {
	components := make([]cbomComponent, 0, len(report.Inventory))
	for _, algorithmInfo := range report.Inventory {
		if algorithmInfo.Family == algorithm.FamilyProtocol {
			continue
		}
		family, ok := cbomFamilies[algorithmInfo.ID]
		if !ok {
			family = ""
		}
		component := cbomComponent{
			Type:   "cryptographic-asset",
			BOMRef: "algorithm:" + algorithmInfo.ID,
			Name:   algorithmInfo.Name,
			CryptoProperties: cbomCryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: cbomAlgorithmProperties{
					AlgorithmFamily: family,
					Primitive:       cbomPrimitiveFor(algorithmInfo.ID, algorithmInfo.Family),
				},
			},
		}
		var occurrences []cbomOccurrence
		for _, occurrence := range report.Occurrences {
			if occurrence.AlgorithmID != algorithmInfo.ID {
				continue
			}
			occurrences = append(occurrences, cbomOccurrence{
				Location:          occurrenceLocation(occurrence),
				Line:              occurrence.Line,
				AdditionalContext: occurrenceCommitContext(occurrence),
			})
		}
		if len(occurrences) > 0 {
			component.Evidence = &cbomEvidence{Occurrences: occurrences}
		}
		components = append(components, component)
	}
	standard := report.Standard
	if standard.Name == "" {
		standard = DefaultStandard()
	}
	document := cbomDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.7",
		Version:     1,
		Metadata: cbomMetadata{
			Tools: []cbomTool{{
				Vendor:  "Rodela.ai",
				Name:    report.Tool,
				Version: report.Version,
			}},
			Properties: []cbomProperty{
				{Name: "rprs:standard", Value: standard.Label()},
				{Name: "rprs:levels-reference", Value: standard.LevelsReference},
				{Name: "rprs:status-reference", Value: standard.StatusReference},
				{Name: "rprs:commit", Value: report.Commit},
				{Name: "rprs:commit-subject", Value: report.CommitSubject},
			},
		},
		Components: components,
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(document)
}

func occurrenceCommitContext(occurrence algorithm.Occurrence) string {
	context := "severity " + occurrence.Severity
	if occurrence.Commit != "" {
		context += "; commit " + shortCommit(occurrence.Commit)
	}
	return context
}

func cbomPrimitiveFor(id string, family algorithm.Family) string {
	switch id {
	case "rc4":
		return "stream-cipher"
	case "chacha20-poly1305", "aes-128-gcm", "aes-256-gcm":
		return "ae"
	default:
		return cbomPrimitive(family)
	}
}

func cbomPrimitive(family algorithm.Family) string {
	switch family {
	case algorithm.FamilyKEM:
		return "kem"
	case algorithm.FamilySignature:
		return "signature"
	case algorithm.FamilyKeyExchange:
		return "key-agree"
	case algorithm.FamilyHash:
		return "hash"
	case algorithm.FamilySymmetric:
		return "block-cipher"
	case algorithm.FamilyProtocol:
		return "other"
	default:
		return "unknown"
	}
}

// Keep this helper small and local: it is used only by the CBOM encoder and
// the tests, and the valid values come from the CycloneDX 1.7 schema.
func validCBOMPrimitive(value string) bool {
	switch value {
	case "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
		"pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap",
		"other", "unknown":
		return true
	default:
		return false
	}
}
