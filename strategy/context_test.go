package strategy

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
)

func contextStrategy() Strategy {
	at := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	return Strategy{
		ID: "7-v1", TaskID: 7, Version: 1, Status: StatusActive, CreatedAt: at,
		Plan: advtool.ChainPlan{Selected: []advtool.Selection{
			{ToolID: "subfinder", Operation: "enum", Title: "Subdomain enumeration", Reasons: []string{"discovery is always applicable"}, RequiresAuthorization: true},
			{ToolID: "nuclei", Operation: "scan", Title: "Template scan", Reasons: []string{"templates cover the recorded stack"}},
			{ToolID: "ffuf", Operation: "fuzz", Title: "Web fuzzing", Reasons: []string{"endpoints are discovered"}},
		}},
	}
}

func selectionKey(s Strategy) string {
	var parts []string
	for _, sel := range s.Plan.Selected {
		parts = append(parts, sel.ToolID+"/"+sel.Operation)
	}
	return strings.Join(parts, ",")
}

func TestRefineEmptyContextNeverTouchesThePlan(t *testing.T) {
	st := contextStrategy()
	out, notes := Refine(st, Context{})
	if selectionKey(out) != selectionKey(st) || len(notes) != 0 {
		t.Fatalf("empty context changed the plan: %s (%v)", selectionKey(out), notes)
	}
	if out.VersionReason != st.VersionReason {
		t.Fatal("empty context must not touch the version reason")
	}
}

func TestRefineReordersWithoutAddingOrRemovingSelections(t *testing.T) {
	st := contextStrategy()
	ctx := Context{
		Understanding: &Understanding{Items: []IntelItem{
			{Kind: PropVulnerability, Value: "reflected input", Class: IntelWeak},
		}},
		Paths: []PathContext{
			{Signature: "sig-1", State: "partially_validated", Risk: 20, Missing: []string{"reproduction evidence"}},
		},
		Remediations: []RemediationContext{{FindingID: 3, State: "applied"}},
	}
	out, notes := Refine(st, ctx)
	if len(out.Plan.Selected) != len(st.Plan.Selected) {
		t.Fatalf("selection count changed: %d -> %d", len(st.Plan.Selected), len(out.Plan.Selected))
	}
	seen := map[string]bool{}
	for _, sel := range out.Plan.Selected {
		seen[sel.ToolID+"/"+sel.Operation] = true
	}
	for _, sel := range st.Plan.Selected {
		if !seen[sel.ToolID+"/"+sel.Operation] {
			t.Fatalf("selection %s/%s disappeared", sel.ToolID, sel.Operation)
		}
	}
	if selectionKey(out) == selectionKey(st) {
		t.Fatalf("weak vulnerability evidence plus a partial path should raise web/scan priority, got %s", selectionKey(out))
	}
	if len(notes) == 0 {
		t.Fatal("a reorder must explain itself")
	}
	for i, sel := range out.Plan.Selected {
		if sel.Order != i+1 {
			t.Fatalf("selection %d order = %d", i, sel.Order)
		}
	}
}

func TestRefinePromotesAnExplicitUnknownArea(t *testing.T) {
	st := contextStrategy()
	st.Plan.Selected = []advtool.Selection{
		{ToolID: "subfinder", Operation: "enum"},
		{ToolID: "testssl", Operation: "scan"},
	}
	ctx := Context{Understanding: &Understanding{Unknown: []Unknown{
		{Area: "tls", Why: "no transport observation was recorded", SuggestedAction: "run a TLS check"},
	}}}
	out, notes := Refine(st, ctx)
	if out.Plan.Selected[0].ToolID != "testssl" {
		t.Fatalf("explicit TLS unknown should promote testssl first, got %s (%v)", selectionKey(out), notes)
	}
	if len(notes) == 0 {
		t.Fatal("promotion must be explained")
	}
}

func TestRefineDemotesScanWhenTheHighestRiskPathIsValidated(t *testing.T) {
	st := contextStrategy()
	ctx := Context{Paths: []PathContext{{Signature: "sig-1", State: "validated", Risk: 30}}}
	out, _ := Refine(st, ctx)
	if out.Plan.Selected[len(out.Plan.Selected)-1].ToolID != "nuclei" {
		t.Fatalf("a validated top path should push broad scanning last, got %s", selectionKey(out))
	}
}

func TestExplainDecisionSeparatesEvidenceRiskAndPrerequisites(t *testing.T) {
	st := contextStrategy()
	ctx := Context{
		Understanding: &Understanding{Items: []IntelItem{{Kind: PropVulnerability, Value: "x", Class: IntelWeak}}},
		Detection:     DetectionContext{Runs: 2, NotDetected: 1},
		Remediations:  []RemediationContext{{FindingID: 4, State: "verification_pending"}},
	}
	d := Decision{Action: "run", ToolID: "subfinder", Operation: "enum", Reason: "discovery is the highest-scoring action"}
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	ex := ExplainDecision(st, d, ctx, now)
	if ex.Action != "run" || ex.ToolID != "subfinder" || ex.Operation != "enum" {
		t.Fatalf("explanation lost the decision identity: %+v", ex)
	}
	if len(ex.Evidence) == 0 {
		t.Fatal("run explanation needs evidence")
	}
	if len(ex.Prerequisites) < 2 {
		t.Fatalf("prerequisites = %v", ex.Prerequisites)
	}
	joined := strings.Join(ex.Prerequisites, " ")
	if !strings.Contains(joined, "authorization") {
		t.Fatal("an authorization-requiring selection must say so")
	}
	if !strings.Contains(ex.Risk, "low") {
		t.Fatalf("subfinder is not intrusive, risk = %q", ex.Risk)
	}
	if ex.ExpectedResult == "" || len(ex.ChangeTriggers) == 0 {
		t.Fatalf("explanation incomplete: %+v", ex)
	}
	if len(ex.Alternatives) != 2 {
		t.Fatalf("alternatives = %v, want the two unchosen selections", ex.Alternatives)
	}
	if ex.ContextDigest != ContextDigest(ctx) || ex.GeneratedAt.IsZero() {
		t.Fatal("explanation must carry the context digest and a time")
	}
	if !strings.Contains(strings.Join(ex.ChangeTriggers, " "), "verification") {
		t.Fatal("a pending remediation should register as a change trigger")
	}
}

func TestExplainDecisionUsesStopReason(t *testing.T) {
	st := contextStrategy()
	d := Decision{Action: "stop", Reason: "budget reached", StopReason: "the execution budget is exhausted"}
	ex := ExplainDecision(st, d, Context{}, time.Time{})
	if ex.Why != d.StopReason {
		t.Fatalf("why = %q, want the stop reason", ex.Why)
	}
	if ex.GeneratedAt.IsZero() {
		t.Fatal("a zero time must be replaced")
	}
}

func TestContextDigestIsStableAndDecisionSensitive(t *testing.T) {
	a := Context{Paths: []PathContext{{Signature: "s", State: "hypothesized", Risk: 12.3}}}
	b := Context{Paths: []PathContext{{Signature: "s", State: "hypothesized", Risk: 12.3}}}
	if ContextDigest(a) != ContextDigest(b) {
		t.Fatal("identical context must produce an identical digest")
	}
	b.Paths[0].State = "validated"
	if ContextDigest(a) == ContextDigest(b) {
		t.Fatal("a state change must change the digest")
	}
	if !(Context{}).Empty() {
		t.Fatal("zero context must be empty")
	}
}

// Milestone D.1: recorded gaps become bounded, recommendation-only objectives.
func TestRecommendCitesPathRetestAndDetectionGaps(t *testing.T) {
	ctx := Context{
		Paths: []PathContext{{
			Signature: "sig-a", State: "hypothesized", Risk: 7.5, Findings: []int64{11, 12},
			Missing: []string{"no verification record for finding #11", "no verification record for finding #12"},
			Target:  "api.example.test",
		}, {
			Signature: "sig-u", State: "unknown", Risk: 3, Target: "edge.example.test",
		}},
		Remediations: []RemediationContext{{FindingID: 11, State: "applied"}},
		Detection:    DetectionContext{Runs: 4, Detected: 1, NotDetected: 1, TelemetryMissing: 2},
	}
	recs := Recommend(ctx)
	kinds := map[string]int{}
	for _, r := range recs {
		kinds[r.Kind]++
		if r.Title == "" || r.Rationale == "" || r.Risk == "" || r.Authorization == "" || r.ExpectedResult == "" {
			t.Fatalf("recommendation %s does not explain itself: %+v", r.ID, r)
		}
	}
	for _, kind := range []string{RecommendDiscovery, RecommendVerification, RecommendRetest, RecommendDetection} {
		if kinds[kind] == 0 {
			t.Fatalf("no %s recommendation in %+v", kind, recs)
		}
	}
	var pathRec, retestRec, telemetryRec *ContextRecommendation
	for i := range recs {
		switch recs[i].ID {
		case "rec-path-sig-a":
			pathRec = &recs[i]
		case "rec-retest-11":
			retestRec = &recs[i]
		case "rec-detection-telemetry":
			telemetryRec = &recs[i]
		}
	}
	if pathRec == nil || len(pathRec.Missing) != 2 || !strings.Contains(pathRec.Rationale, "hypothesized") {
		t.Fatalf("path gap recommendation incomplete: %+v", pathRec)
	}
	if retestRec == nil || !strings.Contains(retestRec.Rationale, "applied") || !strings.Contains(retestRec.ExpectedResult, "independent") {
		t.Fatalf("retest recommendation incomplete: %+v", retestRec)
	}
	if telemetryRec == nil || !strings.Contains(telemetryRec.Rationale, "not a detection failure") {
		t.Fatalf("missing telemetry must be a gap, not a failure: %+v", telemetryRec)
	}
	for _, r := range recs {
		if r.Kind == RecommendDetection && strings.Contains(strings.ToLower(r.Rationale), "compromised") {
			t.Fatalf("detection recommendation overclaims: %+v", r)
		}
	}
}

func TestRecommendDetectionBaselineOnlyWithRecordedPaths(t *testing.T) {
	if recs := Recommend(Context{}); len(recs) != 0 {
		t.Fatalf("an empty context must recommend nothing: %+v", recs)
	}
	recs := Recommend(Context{Paths: []PathContext{{Signature: "s", State: "validated", Risk: 2}}})
	if len(recs) != 1 || recs[0].ID != "rec-detection-baseline" {
		t.Fatalf("expected only a detection baseline, got %+v", recs)
	}
	if !strings.Contains(recs[0].Rationale, "unknown rather than zero") {
		t.Fatalf("baseline must not claim coverage is zero: %+v", recs[0])
	}
}

func TestApplyContextIsIdempotentAndRecommendationOnly(t *testing.T) {
	intel, reason, plan := planFor(webInput())
	base := Generate(intel, reason, plan, opts(t0))
	ctx := Context{
		Paths:        []PathContext{{Signature: "sig-a", State: "partially_validated", Risk: 5, Missing: []string{"no verification record for finding #3"}}},
		Remediations: []RemediationContext{{FindingID: 3, State: "verification_pending"}},
	}
	out1, notes := ApplyContext(base, ctx)
	if selectionKey(out1) != selectionKey(base) || len(out1.Plan.Selected) != len(base.Plan.Selected) {
		t.Fatal("applying context must not add, remove or reorder planned operations")
	}
	if out1.Constraints != base.Constraints {
		t.Fatal("applying context must not change budgets or limits")
	}
	if len(notes) != len(out1.Recommendations) || len(out1.Recommendations) == 0 {
		t.Fatalf("notes = %v, recommendations = %d", notes, len(out1.Recommendations))
	}
	if out1.ContextDigest != ContextDigest(ctx) {
		t.Fatal("the applied strategy must carry the context digest")
	}
	contextObjectives := 0
	for _, o := range out1.Objectives {
		if o.Source != "context" {
			continue
		}
		contextObjectives++
		if len(o.ToolOps) != 0 {
			t.Fatalf("context objective %s carries tool operations: %v", o.ID, o.ToolOps)
		}
		if o.ExpectedResult == "" || o.Authorization == "" || o.Risk == "" {
			t.Fatalf("context objective %s is missing its explanation: %+v", o.ID, o)
		}
	}
	if contextObjectives != len(out1.Recommendations) {
		t.Fatalf("context objectives = %d, recommendations = %d", contextObjectives, len(out1.Recommendations))
	}
	out2, _ := ApplyContext(out1, ctx)
	if len(out2.Objectives) != len(out1.Objectives) || len(out2.Recommendations) != len(out1.Recommendations) {
		t.Fatalf("ApplyContext is not idempotent: %d/%d -> %d/%d",
			len(out1.Objectives), len(out1.Recommendations), len(out2.Objectives), len(out2.Recommendations))
	}
	if v := Validate(out2); !v.OK {
		t.Fatalf("an evidence-driven strategy must validate: %v", v.Errors)
	}
}

func TestReassessVersionsOnContextChangeOnly(t *testing.T) {
	intel, reason, plan := planFor(webInput())
	start := t0.Add(time.Hour)
	first := Generate(intel, reason, plan, opts(start))
	first, _ = ApplyContext(first, Context{})

	ctx := Context{Paths: []PathContext{{Signature: "sig-x", State: "hypothesized", Risk: 6,
		Missing: []string{"no verification record for finding #5"}}}}
	second, why, ok := Reassess(&first, intel, reason, plan, opts(start.Add(time.Minute)), ctx)
	if !ok || second.Version != 2 || second.Supersedes != 1 {
		t.Fatalf("a context-only change must version the strategy (ok=%v version=%d)", ok, second.Version)
	}
	if !strings.Contains(why, "Milestone D.1") {
		t.Fatalf("the version reason must name the evidence class: %q", why)
	}
	if second.ContextDigest != ContextDigest(ctx) || len(second.Recommendations) == 0 {
		t.Fatalf("reassessed strategy lacks the context: %+v", second.Recommendations)
	}
	again, _, ok := Reassess(&second, intel, reason, plan, opts(start.Add(2*time.Minute)), ctx)
	if ok || again.Version != 2 {
		t.Fatalf("unchanged context must not churn versions (ok=%v version=%d)", ok, again.Version)
	}
}
