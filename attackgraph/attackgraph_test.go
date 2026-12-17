package attackgraph

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// fixture builds one task with a root domain, an exposed web host, a
// credential-protected endpoint, a database host, an unverified internal host,
// an app with no network reachability, and findings in every lifecycle state.
func fixture() Input {
	return Input{
		TaskID: 42,
		Assets: []Asset{
			{ID: 1, Type: "root_domain", Domain: "example.com"},
			{ID: 2, Type: "subdomain", Domain: "app.example.com", RootDomain: "example.com"},
			{ID: 3, Type: "service", Domain: "app.example.com", URL: "https://app.example.com", ServiceType: "http"},
			{ID: 4, Type: "endpoint", URL: "https://app.example.com/admin", Method: "POST", ParamCount: 2, HasAuth: true},
			{ID: 5, Type: "subdomain", Domain: "db.example.com", RootDomain: "example.com"},
			{ID: 6, Type: "service", Domain: "db.example.com", URL: "https://db.example.com:5432", Port: 5432, ServiceName: "postgres"},
			{ID: 7, Type: "ip", IP: "203.0.113.10"},
			{ID: 8, Type: "subdomain", Domain: "internal.example.com", RootDomain: "example.com",
				RecordType: "A", RecordValues: []string{"203.0.113.10"}},
			{ID: 9, Type: "app", AppName: "mobile-client"},
		},
		Findings: []Finding{
			{ID: 101, Name: "SQL injection", VulnClass: "sqli", Severity: "high", Verification: "verified", POE: 3, AssetIDs: []int64{2}},
			{ID: 102, Name: "Stored XSS", VulnClass: "xss", Severity: "medium", Verification: "unverified", AssetIDs: []int64{8}},
			{ID: 103, Name: "Broken access control", VulnClass: "idor", Severity: "critical", Verification: "verified", POE: 4, AssetIDs: []int64{4}},
			{ID: 104, Name: "False alarm", VulnClass: "xss", Severity: "low", Verification: "false_positive", AssetIDs: []int64{3}},
			{ID: 105, Name: "Fixed issue", VulnClass: "sqli", Severity: "high", Verification: "verified", Retest: "fixed", AssetIDs: []int64{5}},
			{ID: 106, Name: "Orphan", VulnClass: "misconfig", Severity: "medium", Verification: "verified"},
		},
		Credentials: []Credential{{ID: 201, Domain: "app.example.com", Username: "admin", Source: "agent"}},
	}
}

func findPath(res *Result, target string) *Path {
	for i := range res.Paths {
		if res.Paths[i].Target == target && !res.Paths[i].Alternative {
			return &res.Paths[i]
		}
	}
	return nil
}

func findImpact(res *Result, key string) *ImpactAsset {
	for i := range res.ImpactAssets {
		if res.ImpactAssets[i].Key == key {
			return &res.ImpactAssets[i]
		}
	}
	return nil
}

func TestBuildFindsVerifiedAttackPath(t *testing.T) {
	res := Build(fixture(), Limits{})
	if res.Summary.TaskID != 42 || res.Summary.EntryPoints != 1 {
		t.Fatalf("summary = %+v, want one entry point for the root domain", res.Summary)
	}
	if got := findImpact(res, "a:4"); got == nil || !got.Compromised || !got.Reachable {
		t.Fatalf("protected endpoint impact = %+v, want reachable and compromised", got)
	}
	p := findPath(res, "a:4")
	if p == nil {
		t.Fatal("no path to the protected endpoint")
	}
	if !p.Compromised || p.Hypothesis {
		t.Fatalf("endpoint path compromised/hypothesis = %v/%v, want true/false", p.Compromised, p.Hypothesis)
	}
	if len(p.Steps) != 4 {
		t.Fatalf("endpoint path steps = %d (%+v), want root→subdomain→service→endpoint", len(p.Steps), p.Steps)
	}
	want := []Kind{KindRootDomain, KindSubdomain, KindService, KindEndpoint}
	for i, k := range want {
		if p.Steps[i].Kind != k {
			t.Errorf("step %d kind = %s, want %s", i, p.Steps[i].Kind, k)
		}
	}
	if math.Abs(p.Cost-1.3) > 0.0001 || math.Abs(p.Confidence-0.95) > 0.0001 {
		t.Fatalf("cost/confidence = %.4f/%.4f, want 1.3/0.95", p.Cost, p.Confidence)
	}
	if math.Abs(p.Score-3.69) > 0.01 {
		t.Fatalf("score = %.4f, want ~3.69", p.Score)
	}
	if !containsID(p.VerifiedFindings, 101) || !containsID(p.VerifiedFindings, 103) {
		t.Fatalf("verified findings on path = %v, want 101 and 103", p.VerifiedFindings)
	}
}

func TestCredentialIsAnImpactTarget(t *testing.T) {
	res := Build(fixture(), Limits{})
	cred := findImpact(res, "c:201")
	if cred == nil || !cred.Reachable || !cred.Compromised {
		t.Fatalf("credential impact = %+v, want reachable and compromised", cred)
	}
	p := findPath(res, "c:201")
	if p == nil || !containsID(p.VerifiedFindings, 101) {
		t.Fatalf("credential path = %+v, want the verified finding on the hosting subdomain", p)
	}
	if p.Score <= 0 || p.Steps[len(p.Steps)-1].Kind != KindCredential {
		t.Fatalf("credential path score/terminal = %.2f/%s", p.Score, p.Steps[len(p.Steps)-1].Kind)
	}
}

func TestVerifiedFindingRanksByPathImportance(t *testing.T) {
	res := Build(fixture(), Limits{})
	if len(res.RankedFindings) != 2 {
		t.Fatalf("ranked verified findings = %d (%+v), want 2", len(res.RankedFindings), res.RankedFindings)
	}
	top := res.RankedFindings[0]
	if top.FindingID != 101 {
		t.Fatalf("top finding = %d, want 101 (the subdomain finding gates the credential and endpoint)", top.FindingID)
	}
	if top.BestPath < 0 || res.Paths[top.BestPath].Target != "c:201" {
		t.Fatalf("top finding best path = %d, want the credential path", top.BestPath)
	}
	if top.Severity != "high" || top.Score <= 0 {
		t.Fatalf("top finding severity/score = %q/%.2f; severity must stay raw, score contextual", top.Severity, top.Score)
	}
	if res.RankedFindings[1].FindingID != 103 || res.RankedFindings[1].BestPath < 0 {
		t.Fatalf("second finding = %+v, want 103 with a path", res.RankedFindings[1])
	}
}

func TestUnverifiedFindingIsHypothesisNotCompromise(t *testing.T) {
	res := Build(fixture(), Limits{})
	p := findPath(res, "a:8")
	if p == nil {
		t.Fatal("no hypothesis path to the unverified internal host")
	}
	if p.Compromised {
		t.Fatal("an unverified finding was reported as a compromise")
	}
	if !p.Hypothesis {
		t.Fatal("the path should be labelled a hypothesis")
	}
	if p.Confidence > confUnverified+1e-9 {
		t.Fatalf("hypothesis confidence = %.2f, want <= %.2f", p.Confidence, confUnverified)
	}
	for _, r := range res.RankedFindings {
		if r.FindingID == 102 {
			t.Fatal("an unverified finding was ranked with the verified findings")
		}
	}
	if len(res.Hypotheses) != 1 || res.Hypotheses[0].FindingID != 102 || res.Hypotheses[0].Score <= 0 {
		t.Fatalf("hypotheses = %+v, want finding 102 with a score", res.Hypotheses)
	}
	if res.Summary.UnverifiedFindings != 1 {
		t.Fatalf("unverified count = %d, want 1", res.Summary.UnverifiedFindings)
	}
}

func TestExcludedFindingsNeverCreateEdges(t *testing.T) {
	res := Build(fixture(), Limits{})
	reasons := map[int64]string{}
	for _, e := range res.Excluded {
		reasons[e.FindingID] = e.Reason
	}
	for id, want := range map[int64]string{
		104: "false positive",
		105: "retest",
		106: "no live asset",
	} {
		if !containsWord(reasons[id], want) {
			t.Errorf("exclusion %d = %q, want a reason mentioning %q", id, reasons[id], want)
		}
	}
	for _, p := range res.Paths {
		for _, id := range p.Findings {
			if id == 104 || id == 105 || id == 106 {
				t.Fatalf("excluded finding %d appears on a path", id)
			}
		}
	}
}

func TestReachabilityWithoutFindingsIsNotCompromise(t *testing.T) {
	res := Build(fixture(), Limits{})
	db := findImpact(res, "a:6")
	if db == nil {
		t.Fatal("database service is not listed as an impact asset")
	}
	if !db.Reachable || db.Compromised || db.Hypothesis {
		t.Fatalf("database impact = reachable %v compromised %v hypothesis %v, want true/false/false", db.Reachable, db.Compromised, db.Hypothesis)
	}
	if db.PathIndex != -1 {
		t.Fatalf("database PathIndex = %d, want -1 (reachability only)", db.PathIndex)
	}
	if db.Impact != impactDatabase || !containsWord(stringsJoin(db.Signals), "database") {
		t.Fatalf("database impact = %.1f signals %v", db.Impact, db.Signals)
	}
}

func TestNoEdgeFromSpeculation(t *testing.T) {
	in := Input{
		Assets: []Asset{
			{ID: 1, Type: "subdomain", Domain: "a.example.com"},
			{ID: 2, Type: "subdomain", Domain: "b.other.test", PageTitle: "Admin panel for a.example.com",
				ServiceName: "totally-a-database-trust-me"},
		},
		Findings: []Finding{{ID: 1, Name: "RCE on a.example.com grants access to b.other.test",
			Verification: "verified", AssetIDs: []int64{1}}},
	}
	res := Build(in, Limits{})
	if res.Summary.Edges != 1 { // asset→finding only
		t.Fatalf("edges = %d, want only the finding binding (no invented topology)", res.Summary.Edges)
	}
	for _, p := range res.Paths {
		if p.Target == "a:2" {
			t.Fatalf("free-form text created a path to an unrelated asset: %+v", p)
		}
	}
}

func TestAppAssetIsImpactOnlyNotAnEntry(t *testing.T) {
	in := Input{Assets: []Asset{{ID: 1, Type: "app", AppName: "mobile"}},
		Findings: []Finding{{ID: 1, Name: "Hardcoded key", Verification: "verified", AssetIDs: []int64{1}}}}
	res := Build(in, Limits{})
	if len(res.EntryPoints) != 0 {
		t.Fatalf("entries = %+v, want none for a network-isolated app", res.EntryPoints)
	}
	if len(res.RankedFindings) != 1 || res.RankedFindings[0].BestPath != -1 {
		t.Fatalf("ranked = %+v, want the app finding with no path", res.RankedFindings)
	}
	if !containsWord(res.RankedFindings[0].Why, "no impact target") {
		t.Fatalf("why = %q, want an explicit no-path reason", res.RankedFindings[0].Why)
	}
}

func TestAlternativesAreBoundedAndDifferent(t *testing.T) {
	in := Input{
		Assets: []Asset{
			{ID: 1, Type: "root_domain", Domain: "example.com"},
			{ID: 2, Type: "subdomain", Domain: "app.example.com", RootDomain: "example.com"},
			{ID: 3, Type: "service", Domain: "app.example.com", URL: "https://app.example.com", ServiceType: "http"},
			{ID: 4, Type: "service", Domain: "app.example.com", URL: "https://app.example.com/api", ServiceType: "http"},
			{ID: 5, Type: "endpoint", URL: "https://app.example.com/admin", Method: "POST", HasAuth: true},
		},
		Findings: []Finding{{ID: 1, Name: "Auth bypass", Verification: "verified", AssetIDs: []int64{2}}},
	}
	res := Build(in, Limits{MaxAlternatives: 2})
	var primary, alt *Path
	for i := range res.Paths {
		if res.Paths[i].Target != "a:5" {
			continue
		}
		if res.Paths[i].Alternative {
			alt = &res.Paths[i]
		} else if primary == nil {
			primary = &res.Paths[i]
		}
	}
	if primary == nil || alt == nil {
		t.Fatalf("paths = %+v, want a primary and one alternative to the endpoint", res.Paths)
	}
	if reflect.DeepEqual(stepKeys(primary), stepKeys(alt)) {
		t.Fatal("the alternative repeats the primary route")
	}
	if !alt.Compromised {
		t.Fatal("the alternative also passes the verified finding and must stay compromised")
	}
}

func TestDeterministicBuild(t *testing.T) {
	a := Build(fixture(), Limits{})
	b := Build(fixture(), Limits{})
	if !reflect.DeepEqual(a, b) {
		t.Fatal("two builds over identical input differ")
	}
}

func TestLimitsTruncateAndSaySo(t *testing.T) {
	res := Build(fixture(), Limits{MaxPaths: 1, MaxEntries: 1, MaxHops: 2})
	if !res.Truncated {
		t.Fatal("a capped analysis must report truncated=true")
	}
	if len(res.Paths) > 1 || len(res.EntryPoints) > 1 {
		t.Fatalf("paths/entries = %d/%d, want <= 1", len(res.Paths), len(res.EntryPoints))
	}
	for _, p := range res.Paths {
		if p.Hops > 2 {
			t.Fatalf("path hops = %d, want <= 2", p.Hops)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	res := Build(Input{}, Limits{})
	if res.Summary.Nodes != 0 || len(res.Paths) != 0 || len(res.EntryPoints) != 0 {
		t.Fatalf("empty graph = %+v", res.Summary)
	}
	if len(res.Notes) == 0 {
		t.Fatal("an empty graph should explain that no entry asset was found")
	}
}

func TestFindingConfidenceStates(t *testing.T) {
	cases := []struct {
		f    Finding
		want float64
	}{
		{Finding{Verification: "verified"}, confVerifiedFinding},
		{Finding{Verification: "unverified"}, confUnverified},
		{Finding{Verification: "blocked"}, confBlocked},
		{Finding{Verification: "not_assessed"}, confNotAssessed},
		{Finding{Verification: "unverified", Retest: "reproduced"}, confRetestRepro},
	}
	for _, c := range cases {
		if got := findingConfidence(c.f); got != c.want {
			t.Errorf("%+v confidence = %v, want %v", c.f, got, c.want)
		}
	}
	if !findingVerified(Finding{Verification: "unverified", Retest: "reproduced"}) {
		t.Fatal("a reproduced retest is evidence and must count as verified")
	}
}

func TestImpactClassification(t *testing.T) {
	cases := []struct {
		a    Asset
		want float64
	}{
		{Asset{Type: "service", ServiceName: "mysql"}, impactDatabase},
		{Asset{Type: "service", Port: 6379}, impactDatabase},
		{Asset{Type: "service", HasAuth: true}, impactAuthService},
		{Asset{Type: "endpoint", ParamCount: 1}, impactEndpointParams},
		{Asset{Type: "endpoint", Method: "DELETE"}, impactMutatingEndpoint},
		{Asset{Type: "app"}, impactApp},
		{Asset{Type: "subdomain", ServiceName: "admin-portal"}, 0},
	}
	for _, c := range cases {
		if got, _ := impactOf(c.a); got != c.want {
			t.Errorf("%+v impact = %v, want %v", c.a, got, c.want)
		}
	}
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func containsWord(s, word string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(word))
}

func stringsJoin(parts []string) string {
	return strings.Join(parts, " ")
}

func stepKeys(p *Path) []string {
	out := make([]string, len(p.Steps))
	for i, s := range p.Steps {
		out[i] = s.Key
	}
	return out
}
