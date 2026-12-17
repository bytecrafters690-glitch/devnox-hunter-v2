package covsched

import "testing"

func TestPlanOrdersByPriority(t *testing.T) {
	cells := []EndpointCell{
		{Endpoint: "/a", VulnClass: "exposure", Priority: Priority("exposure"), State: "pending"},
		{Endpoint: "/a", VulnClass: "sqli", Priority: Priority("sqli"), State: "pending"},
		{Endpoint: "/b", VulnClass: "xss", Priority: Priority("xss"), State: "pending"},
	}
	got := Plan(cells, 0)
	if got[0].VulnClass != "sqli" {
		t.Fatalf("first should be sqli, got %s", got[0].VulnClass)
	}
}

func TestPlanPrunesTerminal(t *testing.T) {
	cells := []EndpointCell{
		{Endpoint: "/a", VulnClass: "sqli", Priority: 100, State: "hit"},
		{Endpoint: "/a", VulnClass: "xss", Priority: 95, State: "pending"},
		{Endpoint: "/a", VulnClass: "exposure", Priority: 40, State: "exhausted"},
	}
	got := Plan(cells, 0)
	if len(got) != 1 || got[0].VulnClass != "xss" {
		t.Fatalf("expected only xss pending, got %+v", got)
	}
}

func TestPlanRespectsLimit(t *testing.T) {
	cells := []EndpointCell{
		{Endpoint: "/a", VulnClass: "sqli", Priority: 100, State: "pending"},
		{Endpoint: "/a", VulnClass: "xss", Priority: 95, State: "pending"},
		{Endpoint: "/a", VulnClass: "ssrf", Priority: 95, State: "pending"},
	}
	got := Plan(cells, 2)
	if len(got) != 2 {
		t.Fatalf("expected 2 cells, got %d", len(got))
	}
}

func TestCoverageGap(t *testing.T) {
	attempted := map[string]bool{"sqli": true, "xss": true}
	gaps := CoverageGap(DefaultClassList, attempted)
	for _, g := range gaps {
		if g == "sqli" || g == "xss" {
			t.Fatalf("attempted class %s reported as gap", g)
		}
	}
	if len(gaps) == 0 {
		t.Fatal("expected gaps for unattempted classes")
	}
}
