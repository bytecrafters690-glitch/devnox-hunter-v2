package depscan

import (
	"os"
	"testing"
)

func TestParseSARIF(t *testing.T) {
	data, err := os.ReadFile("testdata/sarif_scan.sarif")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	parsed, err := ParseSARIF(data)
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if parsed.Runs != 1 {
		t.Fatalf("runs: got %d, want 1", parsed.Runs)
	}
	if len(parsed.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities: got %d, want 2", len(parsed.Vulnerabilities))
	}
	byID := map[string]Vulnerability{}
	for _, v := range parsed.Vulnerabilities {
		byID[v.ID] = v
	}

	v1, ok := byID["GHSA-xxxx-yyyy-zzzz"]
	if !ok {
		t.Fatal("missing GHSA-xxxx-yyyy-zzzz")
	}
	if !v1.Severity.ScoreKnown || v1.Severity.Score != 8.1 || v1.Severity.Rating != "high" {
		t.Fatalf("security-severity: %+v", v1.Severity)
	}
	if len(v1.CVEs) != 1 || v1.CVEs[0] != "CVE-2024-1234" {
		t.Fatalf("tags as CVEs: %v", v1.CVEs)
	}
	if len(v1.Sources) != 1 || v1.Sources[0] != "package-lock.json" {
		t.Fatalf("sources: %v", v1.Sources)
	}
	if v1.Summary == "" || v1.Details == "" {
		t.Fatalf("message/description missing: %+v", v1)
	}

	v2, ok := byID["CVE-2023-0001"]
	if !ok {
		t.Fatal("missing CVE-2023-0001")
	}
	if v2.Severity.Rating != "medium" || v2.Severity.Source != "sarif" {
		t.Fatalf("level mapping: %+v", v2.Severity)
	}
}

func TestParseSARIFRejectsInvalidDocuments(t *testing.T) {
	cases := map[string]string{
		"empty":           "",
		"not json":        "<sarif/>",
		"wrong version":   `{"version":"1.0","runs":[]}`,
		"missing runs":    `{"version":"2.1.0"}`,
		"runs wrong type": `{"version":"2.1.0","runs":{}}`,
	}
	for name, doc := range cases {
		if _, err := ParseSARIF([]byte(doc)); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}
