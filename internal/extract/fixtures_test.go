package extract

import (
	"context"
	"testing"

	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

// Every pattern needs a positive and a negative fixture. A detector without
// both is not allowed to ship.
func TestEveryPatternHasPositiveAndNegativeFixture(t *testing.T) {
	catalog, patterns := loadPatterns(t)
	extractor := NewPatternExtractor(catalog, patterns)
	positive := map[string]string{
		"code.rsa":                  "use rsa::RsaPrivateKey;",
		"code.ecdsa":                "let _ = ECDSA;",
		"code.eddsa":                `let _ = "Ed25519";`,
		"code.x25519":               `let _ = "X25519";`,
		"code.x25519mlkem768":       `let _ = "X25519MLKEM768";`,
		"code.mlkem":                "use ml_kem::MlKem768;",
		"code.mldsa":                "use ml_dsa::MlDsa65;",
		"code.mldsa44ed25519":       `let _ = "ssh-mldsa44-ed25519";`,
		"code.slhdsa":               `let _ = "SLH-DSA";`,
		"code.sha1":                 "use sha1::Sha1;",
		"code.sha256":               "use sha2::Sha256;",
		"config.tls10":              "ssl_protocols TLSv1;",
		"config.tls11":              "ssl_protocols TLSv1.1;",
		"config.tls12":              "ssl_protocols TLSv1.2;",
		"config.tls13":              "ssl_protocols TLSv1.3;",
		"config.ssh.rsa":            "ssh-rsa",
		"config.ssh.ecdsa":          "ecdsa-sha2-nistp256",
		"config.ssh.eddsa":          "ssh-ed25519",
		"config.ssh.mldsa44ed25519": "ssh-mldsa44-ed25519",
		"config.ssh.mlkem":          "mlkem768x25519-sha256",
		"config.ssh.sntrup":         "sntrup761x25519-sha512",
		"config.tls.mlkem":          "X25519MLKEM768",
		"config.tls.x25519":         "X25519",
		"gateway.jwt.rs256":         `{"alg": "RS256"}`,
		"gateway.jwt.es256":         `{"alg": "ES256"}`,
		"gateway.jwt.eddsa":         `{"alg": "EdDSA"}`,
		"gateway.jwt.mldsa":         `{"alg": "ML-DSA-65"}`,
		"gateway.tls.mlkem":         "X25519MLKEM768",
		"gateway.tls.x25519":        `"X25519"`,
		"text.rsa":                  "RSA",
		"text.ecdsa":                "ECDSA",
		"text.eddsa":                "Ed25519",
		"text.mlkem":                "ML-KEM",
		"text.mldsa":                "ML-DSA",
		"text.mldsa44ed25519":       "ssh-mldsa44-ed25519",
		"text.x25519mlkem768":       "X25519MLKEM768",
	}
	paths := map[algorithm.Kind]string{
		algorithm.KindCode:    "main.go",
		algorithm.KindConfig:  "test.conf",
		algorithm.KindGateway: "openapi.json",
		algorithm.KindText:    "README.md",
	}
	negative := "This line contains no cryptographic algorithm."
	for _, id := range patterns.IDs() {
		pattern, ok := patterns.Lookup(id)
		if !ok {
			t.Fatalf("pattern %s is not selectable", id)
		}
		content, ok := positive[id]
		if !ok {
			t.Fatalf("pattern %s has no positive fixture", id)
		}
		path, ok := paths[pattern.Artifact]
		if !ok {
			t.Fatalf("pattern %s has no path for artifact %s", id, pattern.Artifact)
		}
		occurrences, err := extractor.Extract(context.Background(), Input{Path: path, Kind: pattern.Artifact, Content: []byte(content)})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, occurrence := range occurrences {
			if occurrence.PatternID == id {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("pattern %s did not match its positive fixture", id)
		}
		occurrences, err = extractor.Extract(context.Background(), Input{Path: path, Kind: pattern.Artifact, Content: []byte(negative)})
		if err != nil {
			t.Fatal(err)
		}
		for _, occurrence := range occurrences {
			if occurrence.PatternID == id {
				t.Fatalf("pattern %s matched its negative fixture", id)
			}
		}
	}
}
