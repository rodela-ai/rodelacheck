package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rodela-ai/rodelacheck/data"
	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

func TestCBOMUsesAllowedPrimitivesAndOmitsProtocols(t *testing.T) {
	rep := Report{
		Tool:    "rodelacheck",
		Version: "dev",
		Inventory: []algorithm.Algorithm{
			{ID: "rsa", Name: "RSA", Family: algorithm.FamilySignature, Status: algorithm.StatusQuantumBroken},
			{ID: "x25519mlkem768", Name: "X25519MLKEM768", Family: algorithm.FamilyKEM, Status: algorithm.StatusHybrid},
			{ID: "tls-1.3", Name: "TLS 1.3", Family: algorithm.FamilyProtocol, Status: algorithm.StatusAcceptable},
			{ID: "sha-256", Name: "SHA-256", Family: algorithm.FamilyHash, Status: algorithm.StatusAcceptable},
		},
	}
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, rep); err != nil {
		t.Fatal(err)
	}
	var document struct {
		Components []struct {
			BOMRef           string `json:"bom-ref"`
			CryptoProperties struct {
				AlgorithmProperties struct {
					AlgorithmFamily string `json:"algorithmFamily"`
					Primitive       string `json:"primitive"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	primitiveOK := map[string]bool{
		"drbg": true, "mac": true, "block-cipher": true, "stream-cipher": true,
		"signature": true, "hash": true, "pke": true, "xof": true, "kdf": true,
		"key-agree": true, "kem": true, "ae": true, "combiner": true,
		"key-wrap": true, "other": true, "unknown": true,
	}
	seen := map[string]bool{}
	for _, component := range document.Components {
		seen[component.BOMRef] = true
		primitive := component.CryptoProperties.AlgorithmProperties.Primitive
		if !primitiveOK[primitive] {
			t.Fatalf("invalid primitive %q for %s", primitive, component.BOMRef)
		}
		if strings.Contains(component.BOMRef, "tls-1.3") {
			t.Fatal("protocol must not become an algorithm component")
		}
	}
	if !seen["algorithm:rsa"] || !seen["algorithm:x25519mlkem768"] || !seen["algorithm:sha-256"] {
		t.Fatalf("missing components: %+v", seen)
	}
	if strings.Contains(buf.String(), "nistQuantumSecurityLevel") {
		t.Fatal("unknown NIST category must be omitted")
	}
}

func TestCBOMFamilyValuesAreSchemaSafe(t *testing.T) {
	allowed := map[string]bool{
		"RSASSA-PSS": true, "ECDSA": true, "EdDSA": true, "DSA": true,
		"FFDH": true, "ECDH": true, "ML-KEM": true, "HQC": true,
		"ML-DSA": true, "Falcon": true, "SLH-DSA": true, "LMS": true,
		"XMSS": true, "MD5": true, "SHA-1": true, "SHA-2": true,
		"3DES": true, "RC4": true, "AES": true, "ChaCha20": true,
	}
	for id, family := range cbomFamilies {
		if !allowed[family] {
			t.Fatalf("family %q for %s is not in the CycloneDX 1.7 enum", family, id)
		}
	}
}

func TestCBOMCoversEveryCatalogAlgorithm(t *testing.T) {
	catalog, err := algorithm.LoadCatalogFS(data.FS, "algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	inventory := catalog.All()
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, Report{Tool: "rodelacheck", Version: "dev", Inventory: inventory}); err != nil {
		t.Fatal(err)
	}
	var document struct {
		Components []struct {
			BOMRef           string `json:"bom-ref"`
			CryptoProperties struct {
				AlgorithmProperties struct {
					AlgorithmFamily string `json:"algorithmFamily"`
					Primitive       string `json:"primitive"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Components) == 0 {
		t.Fatal("no CBOM components")
	}
	for _, component := range document.Components {
		if !validCBOMPrimitive(component.CryptoProperties.AlgorithmProperties.Primitive) {
			t.Fatalf("invalid primitive %q", component.CryptoProperties.AlgorithmProperties.Primitive)
		}
		family := component.CryptoProperties.AlgorithmProperties.AlgorithmFamily
		if family != "" {
			if _, ok := cbomFamilies[strings.TrimPrefix(component.BOMRef, "algorithm:")]; !ok {
				t.Fatalf("unexpected family %q for %s", family, component.BOMRef)
			}
		}
	}
}
