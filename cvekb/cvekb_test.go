package cvekb

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCompareOrdersVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.4.49", "2.4.50", -1},
		{"2.4.50", "2.4.51", -1},
		{"2.4.5", "2.4.49", -1},
		{"9.7p1", "9.8p1", -1},
		{"8.5p1", "9.7p1", -1},
		{"2.0-beta9", "2.0", -1},
		{"2.0", "2.0.1", -1},
		{"2.15.0", "2.15", 0},
		{"2.17.1", "2.15.0", 1},
		{"2023.05.3", "2023.05.4", -1},
		{"5.3.17", "5.3.18", -1},
		{"1.2-rc1", "1.2", -1},
		{"1.2", "1.2-rc1", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestInRange(t *testing.T) {
	ranges := []Range{{Introduced: "2.4.49", Fixed: "2.4.50"}}
	for version, want := range map[string]bool{"2.4.48": false, "2.4.49": true, "2.4.49.1": true, "2.4.50": false} {
		got, known := InRange(version, ranges)
		if !known || got != want {
			t.Errorf("InRange(%q) = %v/%v, want %v/true", version, got, known, want)
		}
	}
	if _, known := InRange("", ranges); known {
		t.Error("an empty version must be unknown, not evaluated")
	}
	if _, known := InRange("1.0", nil); known {
		t.Error("no ranges must be unknown, not evaluated")
	}
}

func TestCorpusLoadsAndValidates(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.Entries) < 10 {
		t.Fatalf("corpus has %d entries, expected at least 10", len(c.Entries))
	}
	if len(SHA256()) != 64 {
		t.Fatalf("sha = %q", SHA256())
	}
	automated := 0
	for _, e := range c.Entries {
		if e.Check != nil {
			automated++
			if e.Check.Probe == "oob" && !e.Check.OOB {
				t.Errorf("%s: oob probe without the oob flag", e.CVE)
			}
		} else if strings.TrimSpace(e.ManualReview) == "" {
			t.Errorf("%s: no check and no manual review", e.CVE)
		}
	}
	if automated == 0 {
		t.Fatal("corpus has no automated check")
	}
}

func apache(version string) Asset {
	return Asset{ID: 1, Type: "service", URL: "https://app.example/", Domain: "app.example",
		Technologies: []string{"Apache/" + version + " (Unix)"}}
}

func lookupOne(t *testing.T, assets []Asset, findings []Finding, f Filters) Result {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return Lookup(c, assets, findings, f)
}

func TestApacheVersionRangesAndChecks(t *testing.T) {
	res := lookupOne(t, []Asset{apache("2.4.49")}, nil, Filters{})
	if len(res.Matches) != 1 {
		t.Fatalf("matches = %+v", res.Matches)
	}
	m := res.Matches[0]
	if m.CVE != "CVE-2021-41773" || m.Status != "affected" || m.Confidence != "high" {
		t.Fatalf("match = %+v", m)
	}
	if m.Version != "2.4.49" || !strings.Contains(m.MatchedOn, "Apache/2.4.49") {
		t.Fatalf("version/matched_on = %q / %q", m.Version, m.MatchedOn)
	}
	if m.Check == nil || m.Check.Probe != "differential" || !m.Check.RequiresApproval {
		t.Fatalf("check = %+v", m.Check)
	}
	in := m.Check.VerifyInput
	if in == nil {
		t.Fatal("no verify_finding input for an asset with a URL")
	}
	test := in["test"].(map[string]any)
	if !strings.HasSuffix(test["url"].(string), "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd") {
		t.Fatalf("test url = %q", test["url"])
	}
	if in["proof_contains"] != "root:x:0:0" {
		t.Fatalf("proof = %v", in["proof_contains"])
	}
	// Approval is never pre-set: the engine must still refuse without a human.
	for _, k := range []string{"approve_intrusive", "approve_oob"} {
		if _, ok := in[k]; ok {
			t.Fatalf("verify input presets %s", k)
		}
	}

	res = lookupOne(t, []Asset{apache("2.4.50")}, nil, Filters{})
	if len(res.Matches) != 1 || res.Matches[0].CVE != "CVE-2021-42013" || res.Matches[0].Status != "affected" {
		t.Fatalf("2.4.50 matches = %+v", res.Matches)
	}

	res = lookupOne(t, []Asset{apache("2.4.51")}, nil, Filters{})
	if len(res.Matches) != 0 {
		t.Fatalf("2.4.51 should match nothing affected, got %+v", res.Matches)
	}
	res = lookupOne(t, []Asset{apache("2.4.51")}, nil, Filters{IncludeNotAffected: true})
	if len(res.Matches) != 2 {
		t.Fatalf("include_not_affected should report both entries, got %+v", res.Matches)
	}
	for _, m := range res.Matches {
		if m.Status != "not_affected" {
			t.Errorf("%s status = %q", m.CVE, m.Status)
		}
	}
}

func TestLog4jMatchesWithOOBTemplate(t *testing.T) {
	a := Asset{ID: 2, Domain: "portal.example", Technologies: []string{"log4j-core/2.14.1"}}
	res := lookupOne(t, []Asset{a}, nil, Filters{})
	if len(res.Matches) != 1 {
		t.Fatalf("matches = %+v", res.Matches)
	}
	m := res.Matches[0]
	if m.CVE != "CVE-2021-44228" || m.Status != "affected" {
		t.Fatalf("match = %+v", m)
	}
	if m.Check == nil || m.Check.Probe != "oob" || !m.Check.RequiresApproval || !m.Check.OOB {
		t.Fatalf("check = %+v", m.Check)
	}
	test := m.Check.VerifyInput["test"].(map[string]any)
	headers := test["headers"].(map[string]string)
	if !strings.Contains(headers["User-Agent"], "{{token}}") {
		t.Fatalf("oob payload = %q", headers["User-Agent"])
	}
	// The base URL comes from the domain when the asset has no URL.
	if m.Check.TargetURL != "https://portal.example" {
		t.Fatalf("target url = %q", m.Check.TargetURL)
	}
}

func TestFindingNamesCVEWithoutAsset(t *testing.T) {
	f := Finding{ID: 7, Name: "CVE-2021-44228", VulnClass: "dependency"}
	res := lookupOne(t, nil, []Finding{f}, Filters{})
	if len(res.Matches) != 1 {
		t.Fatalf("matches = %+v", res.Matches)
	}
	m := res.Matches[0]
	if m.Status != "affected" || m.Confidence != "high" || len(m.FindingIDs) != 1 || m.FindingIDs[0] != 7 {
		t.Fatalf("match = %+v", m)
	}
	if m.Check == nil || m.Check.TargetURL != "" || m.Check.VerifyInput != nil {
		t.Fatalf("a finding-only match must carry the template but no target: %+v", m.Check)
	}
}

func TestVersionUnknownIsReview(t *testing.T) {
	a := Asset{ID: 3, URL: "https://wiki.example/", Technologies: []string{"Confluence"}}
	res := lookupOne(t, []Asset{a}, nil, Filters{})
	if len(res.Matches) != 1 {
		t.Fatalf("matches = %+v", res.Matches)
	}
	m := res.Matches[0]
	if m.CVE != "CVE-2022-26134" || m.Status != "review" || m.Confidence != "medium" {
		t.Fatalf("match = %+v", m)
	}
	if m.Check != nil || m.ManualReview == "" {
		t.Fatalf("a manual-review entry must not carry an executable check: %+v", m)
	}
}

func TestTomcatIsNotApacheHTTPD(t *testing.T) {
	a := Asset{ID: 4, Technologies: []string{"Apache Tomcat/9.0.45"}}
	res := lookupOne(t, []Asset{a}, nil, Filters{IncludeNotAffected: true})
	for _, m := range res.Matches {
		if strings.HasPrefix(m.CVE, "CVE-2021-41") || strings.HasPrefix(m.CVE, "CVE-2021-42") {
			t.Fatalf("Tomcat matched an httpd CVE: %+v", m)
		}
	}
}

func TestFiltersAndLimit(t *testing.T) {
	assets := []Asset{
		{ID: 1, Technologies: []string{"Apache/2.4.49"}},
		{ID: 2, Technologies: []string{"Apache/2.4.50"}},
	}
	res := lookupOne(t, assets, nil, Filters{CVE: "cve-2021-42013"})
	if len(res.Matches) != 1 || res.Matches[0].CVE != "CVE-2021-42013" {
		t.Fatalf("cve filter = %+v", res.Matches)
	}
	res = lookupOne(t, assets, nil, Filters{Product: "apache http"})
	if len(res.Matches) != 2 {
		t.Fatalf("product filter = %+v", res.Matches)
	}
	res = lookupOne(t, assets, nil, Filters{Limit: 1})
	if len(res.Matches) != 1 || !res.Truncated {
		t.Fatalf("limit = %+v truncated=%v", res.Matches, res.Truncated)
	}
}

func TestLookupIsDeterministic(t *testing.T) {
	assets := []Asset{
		{ID: 2, Technologies: []string{"Apache/2.4.49"}},
		{ID: 1, URL: "https://a.example/", Technologies: []string{"OpenSSH_9.7p1"}},
	}
	findings := []Finding{{ID: 9, Name: "CVE-2021-44228"}}
	a := lookupOne(t, assets, findings, Filters{IncludeNotAffected: true})
	b := lookupOne(t, assets, findings, Filters{IncludeNotAffected: true})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("two runs differ:\n%+v\n%+v", a, b)
	}
	// Ordering is by CVE then asset id.
	for i := 1; i < len(a.Matches); i++ {
		p, c := a.Matches[i-1], a.Matches[i]
		if p.CVE > c.CVE || (p.CVE == c.CVE && p.AssetID > c.AssetID) {
			t.Fatalf("unsorted at %d: %+v then %+v", i, p, c)
		}
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "CVE-2024-6387") {
		t.Fatalf("OpenSSH asset did not match: %s", raw)
	}
}
