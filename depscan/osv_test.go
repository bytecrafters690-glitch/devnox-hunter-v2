package depscan

import (
	"os"
	"testing"
)

func TestParseOSVJSON(t *testing.T) {
	data, err := os.ReadFile("testdata/osv_scan.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	parsed, err := ParseOSVJSON(data)
	if err != nil {
		t.Fatalf("ParseOSVJSON: %v", err)
	}
	if parsed.Sources != 2 {
		t.Fatalf("sources: got %d, want 2", parsed.Sources)
	}
	if parsed.Packages != 2 {
		t.Fatalf("packages: got %d, want 2", parsed.Packages)
	}
	if len(parsed.Vulnerabilities) != 3 {
		t.Fatalf("vulnerabilities: got %d, want 3", len(parsed.Vulnerabilities))
	}

	byID := map[string]Vulnerability{}
	for _, v := range parsed.Vulnerabilities {
		byID[v.ID] = v
	}

	v1, ok := byID["GHSA-aaaa-bbbb-cccc"]
	if !ok {
		t.Fatal("missing GHSA-aaaa-bbbb-cccc")
	}
	if v1.Severity.Rating != "critical" || !v1.Severity.ScoreKnown || v1.Severity.Score != 9.8 {
		t.Fatalf("unexpected severity: %+v", v1.Severity)
	}
	if len(v1.CVEs) != 1 || v1.CVEs[0] != "CVE-2024-12345" {
		t.Fatalf("CVE extraction: %v", v1.CVEs)
	}
	if len(v1.Packages) != 1 || v1.Packages[0].Name != "golang.org/x/text" {
		t.Fatalf("packages: %+v", v1.Packages)
	}
	if len(v1.Packages[0].FixedVersions) != 1 || v1.Packages[0].FixedVersions[0] != "1.2.4" {
		t.Fatalf("fixed versions: %v", v1.Packages[0].FixedVersions)
	}
	if len(v1.References) != 2 {
		t.Fatalf("references: got %d, want 2", len(v1.References))
	}

	v2, ok := byID["CVE-2024-9999"]
	if !ok {
		t.Fatal("missing CVE-2024-9999")
	}
	if v2.Severity.Rating != "high" || v2.Severity.ScoreKnown {
		t.Fatalf("advisory severity: %+v", v2.Severity)
	}
	if v2.Severity.Source != "database_specific" {
		t.Fatalf("severity source: %q", v2.Severity.Source)
	}

	v3, ok := byID["GHSA-bbbb-cccc-dddd"]
	if !ok {
		t.Fatal("missing GHSA-bbbb-cccc-dddd")
	}
	if v3.Severity.Rating != "critical" || !v3.Severity.ScoreKnown || v3.Severity.Score != 9.3 {
		t.Fatalf("v4 should be scored by the FIRST tables: %+v", v3.Severity)
	}
	if v3.Severity.Version != "4.0" || v3.Severity.Source != "cvss" {
		t.Fatalf("v4 vector metadata: %+v", v3.Severity)
	}
	if v3.Severity.Vector == "" {
		t.Fatal("v4 vector should be preserved")
	}
	if len(v3.Packages) != 1 || len(v3.Packages[0].Ranges) != 1 || v3.Packages[0].Ranges[0].LastAffected != "1.3.0" {
		t.Fatalf("ranges: %+v", v3.Packages)
	}
}

func TestParseOSVJSONSkipsIncompleteEntries(t *testing.T) {
	data, err := os.ReadFile("testdata/osv_skipped.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	parsed, err := ParseOSVJSON(data)
	if err != nil {
		t.Fatalf("ParseOSVJSON: %v", err)
	}
	if parsed.Skipped != 2 {
		t.Fatalf("skipped: got %d, want 2", parsed.Skipped)
	}
	if len(parsed.Vulnerabilities) != 1 || parsed.Vulnerabilities[0].ID != "GHSA-keep-1111-1111" {
		t.Fatalf("kept vulnerabilities: %+v", parsed.Vulnerabilities)
	}
	if got := parsed.Vulnerabilities[0].Severity.Score; got != 7.5 {
		t.Fatalf("score: got %v, want 7.5", got)
	}
}

func TestParseOSVJSONRejectsInvalidDocuments(t *testing.T) {
	cases := map[string]string{
		"empty":           "",
		"not json":        "not json at all",
		"missing results": `{"foo": 1}`,
		"null results":    `{"results": null}`,
		"wrong type":      `{"results": {"path": "x"}}`,
	}
	for name, doc := range cases {
		if _, err := ParseOSVJSON([]byte(doc)); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}
