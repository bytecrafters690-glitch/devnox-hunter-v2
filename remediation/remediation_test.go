package remediation

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/attackgraph"
)

func finding(id int64, class, name, severity, verification, status, retest string, assets ...int64) attackgraph.Finding {
	return attackgraph.Finding{
		ID: id, VulnClass: class, Name: name, Severity: severity,
		Verification: verification, Status: status, Retest: retest, AssetIDs: assets,
	}
}

func path(rank int, score float64, compromised bool, findings []int64, assetSteps ...int64) attackgraph.Path {
	steps := make([]attackgraph.Step, 0, len(assetSteps))
	for i, id := range assetSteps {
		st := attackgraph.Step{AssetID: id}
		if i == 0 {
			st.Via = "entry"
		}
		steps = append(steps, st)
	}
	return attackgraph.Path{
		Rank: rank, Score: score, Compromised: compromised, Hypothesis: !compromised,
		Findings: findings, Steps: steps,
	}
}

func actionFor(t *testing.T, res *Result, findingID int64) Action {
	t.Helper()
	for _, a := range res.Actions {
		for _, id := range a.Findings {
			if id == findingID {
				return a
			}
		}
	}
	t.Fatalf("no action covers finding %d in %+v", findingID, res.Actions)
	return Action{}
}

func TestPlanPicksChokePointByWeightedCoverage(t *testing.T) {
	in := Input{
		TaskID: 7,
		Findings: []attackgraph.Finding{
			finding(101, "SQL injection", "error-based SQLi", "high", "verified", "pending", "", 1),
			finding(102, "Cross-site scripting", "reflected XSS", "medium", "verified", "pending", "", 1),
			finding(103, "SQL injection", "blind SQLi", "high", "unverified", "pending", "", 2),
		},
		Graph: &attackgraph.Result{Paths: []attackgraph.Path{
			path(1, 9, true, []int64{101}, 1),
			path(2, 8, true, []int64{102}, 1),
			path(3, 1, false, []int64{103}, 2),
		}},
	}
	res := Plan(in, Options{})
	if len(res.Actions) != 2 {
		t.Fatalf("actions = %+v, want the SQLi group and the XSS group", res.Actions)
	}
	sqli := actionFor(t, res, 101)
	if sqli.ID != "fix:sql-injection" || sqli.Order != 1 {
		t.Fatalf("first action = %+v, want the SQLi choke point first (weight 19 > 16)", sqli)
	}
	if !reflect.DeepEqual(sqli.Findings, []int64{101, 103}) {
		t.Fatalf("sqli findings = %v, want both SQLi findings grouped", sqli.Findings)
	}
	if sqli.CompromisedPathsClosed != 1 || sqli.HypothesisPathsClosed != 1 {
		t.Fatalf("sqli coverage = %d compromised / %d hypothesis", sqli.CompromisedPathsClosed, sqli.HypothesisPathsClosed)
	}
	if !reflect.DeepEqual(sqli.PathsClosed, []int{1, 3}) {
		t.Fatalf("sqli paths = %v, want 1 and 3", sqli.PathsClosed)
	}
	if res.Summary.ChokePoints != 1 || res.Summary.PathsCovered != 3 || res.Summary.UncoveredPaths != 0 {
		t.Fatalf("summary = %+v, want one choke point, all paths covered", res.Summary)
	}
	if sqli.Status != StatusPending {
		t.Fatalf("status = %s, want pending_retest without a retest", sqli.Status)
	}
	if !strings.Contains(sqli.Why, "closes 2 attack path(s)") {
		t.Fatalf("why = %q", sqli.Why)
	}
}

func TestRootCauseGroupingMergesSameClass(t *testing.T) {
	in := Input{Findings: []attackgraph.Finding{
		finding(201, "SQL Injection", "login SQLi", "high", "verified", "pending", "", 1),
		finding(202, "SQL Injection", "search SQLi", "critical", "unverified", "pending", "", 2),
	}, Assets: []attackgraph.Asset{
		{ID: 1, Type: "service", Domain: "a.example.com"},
		{ID: 2, Type: "service", Domain: "b.example.com"},
	}}
	res := Plan(in, Options{})
	if len(res.Actions) != 1 {
		t.Fatalf("actions = %+v, want one root-cause action", res.Actions)
	}
	a := res.Actions[0]
	if a.Kind != "code_fix" || a.RootCause != "SQL injection" || a.Severity != "critical" {
		t.Fatalf("action = %+v, want code_fix / SQL injection / critical", a)
	}
	if !reflect.DeepEqual(a.Findings, []int64{201, 202}) || !reflect.DeepEqual(a.Assets, []int64{1, 2}) {
		t.Fatalf("findings/assets = %v/%v", a.Findings, a.Assets)
	}
	if len(a.AssetLabels) != 2 || a.AssetLabels[0] != "a.example.com" {
		t.Fatalf("labels = %v", a.AssetLabels)
	}
	if len(a.Guidance) == 0 || !strings.Contains(strings.Join(a.Guidance, " "), "parameterized") {
		t.Fatalf("guidance = %v, want parameterized-query guidance", a.Guidance)
	}
	if a.Status != StatusPending {
		t.Fatalf("status = %s, want pending", a.Status)
	}
}

func TestRetestIsTheOnlyFixVerification(t *testing.T) {
	in := Input{Findings: []attackgraph.Finding{
		finding(301, "SQL injection", "sqli", "high", "verified", "pending", "fixed", 1),
		finding(302, "Cross-site scripting", "xss", "high", "verified", "pending", "reproduced", 1),
		finding(303, "Command injection", "rce", "critical", "verified", "pending", "inconclusive", 1),
		finding(304, "SSRF", "ssrf", "high", "unverified", "pending", "", 1),
	}}
	res := Plan(in, Options{})
	if got := actionFor(t, res, 301).Status; got != StatusVerified {
		t.Fatalf("retest fixed = %s, want %s", got, StatusVerified)
	}
	if got := actionFor(t, res, 302).Status; got != StatusRegressed {
		t.Fatalf("retest reproduced = %s, want %s", got, StatusRegressed)
	}
	if got := actionFor(t, res, 303).Status; got != StatusInconclusive {
		t.Fatalf("retest inconclusive = %s, want %s", got, StatusInconclusive)
	}
	if got := actionFor(t, res, 304).Status; got != StatusPending {
		t.Fatalf("no retest = %s, want %s", got, StatusPending)
	}
	if res.Summary.VerifiedActions != 1 || res.Summary.RegressedActions != 1 || res.Summary.PendingActions != 2 {
		t.Fatalf("summary = %+v, want 1 verified / 1 regressed / 2 pending", res.Summary)
	}
	if !strings.Contains(actionFor(t, res, 301).Why, "verified fixed by a completed retest") {
		t.Fatalf("why = %q", actionFor(t, res, 301).Why)
	}
}

func TestDisposedFindingsAreSkipped(t *testing.T) {
	in := Input{Findings: []attackgraph.Finding{
		finding(401, "SQL injection", "sqli", "high", "false_positive", "pending", "", 1),
		finding(402, "SQL injection", "sqli", "high", "verified", "duplicate", "", 1),
		finding(403, "SQL injection", "sqli", "high", "verified", "ignored", "", 1),
		finding(404, "SQL injection", "sqli", "high", "verified", "false_positive", "", 1),
	}}
	res := Plan(in, Options{})
	if len(res.Actions) != 0 {
		t.Fatalf("actions = %+v, want none for disposed findings", res.Actions)
	}
	if len(res.Skipped) != 4 || res.Summary.SkippedFindings != 4 {
		t.Fatalf("skipped = %+v, want all four with reasons", res.Skipped)
	}
	for _, s := range res.Skipped {
		if strings.TrimSpace(s.Reason) == "" {
			t.Fatalf("skipped %d has no reason", s.FindingID)
		}
	}
}

func TestDependencyOrdersUpstreamFixFirst(t *testing.T) {
	in := Input{
		Findings: []attackgraph.Finding{
			// Upstream finding: XSS on the entry asset (lexicographically later ID).
			finding(501, "Cross-site scripting", "xss", "medium", "verified", "pending", "", 10),
			// Downstream finding: command injection on a deeper asset.
			finding(502, "Command injection", "rce", "critical", "verified", "pending", "", 11),
		},
		Graph: &attackgraph.Result{Paths: []attackgraph.Path{
			path(1, 10, true, []int64{501, 502}, 10, 11),
		}},
	}
	res := Plan(in, Options{})
	if len(res.Actions) != 2 {
		t.Fatalf("actions = %+v", res.Actions)
	}
	if res.Actions[0].ID != "fix:cross-site-scripting" {
		t.Fatalf("order = %s, %s; want the upstream XSS fix first", res.Actions[0].ID, res.Actions[1].ID)
	}
	if res.Actions[0].Order != 1 || res.Actions[1].Order != 2 {
		t.Fatalf("orders = %d, %d", res.Actions[0].Order, res.Actions[1].Order)
	}
}

func TestMaxItemsTruncatesAndListsUncovered(t *testing.T) {
	in := Input{
		Findings: []attackgraph.Finding{
			finding(601, "SQL injection", "sqli", "high", "verified", "pending", "", 1),
			finding(602, "Cross-site scripting", "xss", "medium", "verified", "pending", "", 1),
		},
		Graph: &attackgraph.Result{Paths: []attackgraph.Path{
			path(1, 9, true, []int64{601}, 1),
			path(2, 2, true, []int64{602}, 1),
		}},
	}
	res := Plan(in, Options{MaxItems: 1})
	if !res.Truncated || len(res.Actions) != 1 {
		t.Fatalf("truncated/actions = %v/%d, want one retained action", res.Truncated, len(res.Actions))
	}
	if res.Summary.UncoveredPaths != 1 || len(res.Uncovered) != 1 || res.Uncovered[0].Rank != 2 {
		t.Fatalf("uncovered = %+v, want path 2", res.Uncovered)
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n, "max_items=1") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("notes = %v, want the truncation note", res.Notes)
	}
}

func TestUnknownClassStillGetsAVerifyAndFixAction(t *testing.T) {
	in := Input{Findings: []attackgraph.Finding{
		finding(701, "", "strange behaviour on /x", "", "unverified", "pending", "", 1),
	}}
	res := Plan(in, Options{})
	if len(res.Actions) != 1 {
		t.Fatalf("actions = %+v", res.Actions)
	}
	a := res.Actions[0]
	if a.Kind != "verify_and_fix" || len(a.Guidance) == 0 {
		t.Fatalf("action = %+v, want verify_and_fix with guidance", a)
	}
	if strings.Contains(strings.Join(a.Guidance, " "), "CVE-") {
		t.Fatalf("guidance invents a CVE: %v", a.Guidance)
	}
}

func TestPlanIsDeterministic(t *testing.T) {
	in := Input{
		TaskID: 3,
		Findings: []attackgraph.Finding{
			finding(801, "SQL injection", "sqli", "high", "verified", "pending", "", 1),
			finding(802, "Cross-site scripting", "xss", "medium", "verified", "pending", "", 2),
			finding(803, "SQL injection", "sqli", "high", "unverified", "pending", "", 2),
		},
		Assets: []attackgraph.Asset{{ID: 1, Domain: "a"}, {ID: 2, Domain: "b"}},
		Graph: &attackgraph.Result{Paths: []attackgraph.Path{
			path(1, 5, true, []int64{801}, 1),
			path(2, 3, false, []int64{802, 803}, 2),
		}},
	}
	first := Plan(in, Options{})
	second := Plan(in, Options{})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("plan is not deterministic:\n%+v\n%+v", first, second)
	}
}

func TestEmptyPlan(t *testing.T) {
	res := Plan(Input{}, Options{})
	if res == nil || len(res.Actions) != 0 || res.Summary.Actions != 0 {
		t.Fatalf("plan = %+v, want an empty result", res)
	}
	if res.Summary.Paths != 0 || res.Summary.PathsCovered != 0 {
		t.Fatalf("summary = %+v", res.Summary)
	}
}
