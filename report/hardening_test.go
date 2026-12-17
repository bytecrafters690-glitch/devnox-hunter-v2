package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func findingFixture() *db.DBFinding {
	return &db.DBFinding{
		ID: 7, VulnClass: "sqli", Name: "SQLi in search", Severity: "high",
		Summary: "Quote in q parameter breaks SQL syntax",
		Evidence: "GET /search?q=' → 500 SQL syntax error",
		Status: "confirmed", VerificationStatus: "verified",
		CreatedAt: time.Now(),
		TrafficBindings: []db.FindingTrafficBinding{{
			Snapshot: db.TrafficEvidenceSnapshot{
				Method: "GET", URL: "http://t/search?q=%27", Status: 500,
				ReqHead: "GET /search?q=%27 HTTP/1.1\r\nHost: t\r\nUser-Agent: curl\r\n",
			},
		}},
	}
}

func TestGateEligible(t *testing.T) {
	g := Gate(findingFixture(), map[string]int{"high": 500})
	if !g.Eligible {
		t.Fatalf("expected eligible, got %+v", g)
	}
	if g.CVSSScore <= 0 || !strings.HasPrefix(g.CVSSVector, "CVSS:4.0/") {
		t.Fatalf("bad cvss: %s %.1f", g.CVSSVector, g.CVSSScore)
	}
	if g.RewardUSD == nil || *g.RewardUSD != 500 {
		t.Fatalf("reward not mapped: %+v", g.RewardUSD)
	}
}

func TestGateAutoRejectLowEvidence(t *testing.T) {
	f := findingFixture()
	f.TrafficBindings = nil
	f.Evidence = ""
	f.Report = ""
	f.VerificationStatus = ""
	g := Gate(f, nil)
	if g.Eligible {
		t.Fatal("low-evidence finding must be auto-rejected")
	}
	if !strings.Contains(g.Reason, "insufficient evidence") {
		t.Fatalf("bad reason: %s", g.Reason)
	}
}

func TestGateMissingFieldsFlagged(t *testing.T) {
	f := findingFixture()
	f.Summary = ""
	g := Gate(f, nil)
	if g.Eligible && len(g.Flags) == 0 {
		t.Fatal("expected missing-field flags")
	}
}

func TestRedactText(t *testing.T) {
	in := "token=ghp_abcdefghijklmnopqrstuvwxyz123456 and Bearer abcdefghijklmnopqrstuvwxyz12345"
	out := RedactText(in)
	if strings.Contains(out, "ghp_") || strings.Contains(out, "Bearer abc") {
		t.Fatalf("secret not redacted: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatal("expected [REDACTED] marker")
	}
}

func TestGateFlagsSecrets(t *testing.T) {
	f := findingFixture()
	f.Evidence = "leaked key AKIAIOSFODNN7EXAMPLE in response"
	g := Gate(f, nil)
	found := false
	for _, fl := range g.Flags {
		if strings.Contains(fl, "secrets") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected secrets flag, got %+v", g.Flags)
	}
}

func TestCurlPOC(t *testing.T) {
	curl := CurlPoC(findingFixture())
	if !strings.Contains(curl, "curl -i -X GET 'http://t/search?q=%27'") {
		t.Fatalf("bad curl: %s", curl)
	}
	if !strings.Contains(curl, "-H 'User-Agent: curl'") {
		t.Fatalf("headers missing: %s", curl)
	}
	if strings.Contains(curl, "Host:") {
		t.Fatal("Host header should be skipped")
	}
}

func TestCurlPOCNoEvidence(t *testing.T) {
	f := findingFixture()
	f.TrafficBindings = nil
	if CurlPoC(f) != "# no traffic evidence bound — curl PoC unavailable" {
		t.Fatal("expected unavailable marker")
	}
}

func TestTemplates(t *testing.T) {
	f := findingFixture()
	g := Gate(f, nil)
	h1 := HackerOneMarkdown(f, g)
	for _, want := range []string{"Steps To Reproduce", "Impact", "Remediation", "curl -i"} {
		if !strings.Contains(h1, want) {
			t.Fatalf("h1 template missing %q", want)
		}
	}
	bc := BugcrowdMarkdown(f, g)
	for _, want := range []string{"VRT category", "Proof of Concept", "Severity"} {
		if !strings.Contains(bc, want) {
			t.Fatalf("bc template missing %q", want)
		}
	}
}
