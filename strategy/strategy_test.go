package strategy

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func webInput() Input {
	return Input{
		TaskID: 1, Target: "https://blog.example", Now: t0,
		Assets: []AssetInput{
			{ID: 1, Type: "root_domain", Domain: "example.com", LastSeen: t0},
			{ID: 2, Type: "endpoint", Domain: "blog.example", RootDomain: "example.com",
				URL: "https://blog.example", ServiceType: "https", Port: 443,
				Technologies: []string{"WordPress", "nginx"}, LastSeen: t0},
		},
	}
}

func networkInput() Input {
	return Input{
		TaskID: 2, Target: "10.0.0.5", Now: t0,
		Assets: []AssetInput{
			{ID: 10, Type: "ip", IP: "10.0.0.5", ServiceType: "ssh", ServiceName: "OpenSSH 8.2", Port: 22, LastSeen: t0},
		},
	}
}

// profileFromIntel mirrors server.derivedTargetProfile's mapping so a pure test
// exercises the plan the server would build.
func profileFromIntel(intel Intelligence) advtool.TargetProfile {
	p := advtool.TargetProfile{Target: intel.Target}
	kinds := map[string]bool{}
	api := false
	for _, t := range intel.Technologies {
		switch strings.ToLower(t.Value) {
		case "api", "rest", "graphql", "grpc", "soap", "openapi", "swagger":
			api = true
		}
	}
	for _, k := range intel.Kinds {
		switch strings.ToLower(k.Value) {
		case "endpoint", "service":
			kinds["web_app"] = true
		case "ip":
			kinds["network_service"] = true
		case "subdomain", "root_domain":
			kinds["host"] = true
		case "app":
			kinds["mobile_app"] = true
		}
	}
	for _, e := range intel.Endpoints {
		if strings.Contains(strings.ToLower(e.Value), "/api") {
			api = true
		}
	}
	if api {
		kinds["api"] = true
	}
	for k := range kinds {
		p.Kinds = append(p.Kinds, k)
	}
	for _, t := range intel.Technologies {
		p.Technologies = append(p.Technologies, t.Value)
	}
	for _, s := range intel.Services {
		p.Services = append(p.Services, s.Value)
	}
	for _, e := range intel.Endpoints {
		p.Endpoints = append(p.Endpoints, e.Value)
	}
	return p
}

func planFor(in Input) (Intelligence, Reasoning, advtool.ChainPlan) {
	intel := BuildIntelligence(in)
	recs := make([]advtool.RunRecord, 0, len(in.Runs))
	for _, r := range in.Runs {
		recs = append(recs, advtool.RunRecord{ID: r.ID, ToolID: r.ToolID, Operation: r.Operation, Target: r.Target, Status: r.Status})
	}
	plan := advtool.BuildPlan(profileFromIntel(intel), recs, advtool.PlanOptions{})
	reason := Reason(in, intel, plan)
	return intel, reason, plan
}

func opts(now time.Time) Options {
	return Options{Budget: 5, MaxDepth: 8, MaxRetries: 1, TimeLimitMinutes: 60, Now: now}
}

func selectedOps(plan advtool.ChainPlan) []string {
	out := make([]string, 0, len(plan.Selected))
	for _, s := range plan.Selected {
		out = append(out, s.ToolID+"/"+s.Operation)
	}
	return out
}

// 1. Different target architectures produce different strategies.
func TestDifferentArchitecturesDifferentStrategies(t *testing.T) {
	wi, wr, wp := planFor(webInput())
	ws := Generate(wi, wr, wp, opts(t0))
	ni, nr, np := planFor(networkInput())
	ns := Generate(ni, nr, np, opts(t0))

	if errs := Validate(ws).Errors; len(errs) > 0 {
		t.Fatalf("web strategy invalid: %v", errs)
	}
	if errs := Validate(ns).Errors; len(errs) > 0 {
		t.Fatalf("network strategy invalid: %v", errs)
	}
	webOps := strings.Join(selectedOps(wp), ",")
	netOps := strings.Join(selectedOps(np), ",")
	if webOps == netOps {
		t.Fatalf("expected different operation sets, both %q", webOps)
	}
	if ws.Summary == ns.Summary {
		t.Fatal("expected different strategy summaries")
	}
	webAreas := objectiveAreas(ws)
	netAreas := objectiveAreas(ns)
	if strings.Join(webAreas, ",") == strings.Join(netAreas, ",") {
		t.Fatalf("expected different objective areas, both %v", webAreas)
	}
	if !strings.Contains(webOps, "nuclei_templates/scan") {
		t.Fatalf("web plan should include a template scan, got %q", webOps)
	}
}

func objectiveAreas(s Strategy) []string {
	out := make([]string, 0, len(s.Objectives))
	for _, o := range s.Objectives {
		out = append(out, o.Area)
	}
	return out
}

// 2. Missing intelligence produces an investigation objective, not a guess.
func TestMissingIntelligenceCreatesInvestigation(t *testing.T) {
	in := Input{TaskID: 3, Now: t0}
	intel, reason, plan := planFor(in)
	if len(intel.Unknown) == 0 {
		t.Fatal("empty target must record unknown areas")
	}
	if len(intel.Technologies) != 0 || len(intel.Services) != 0 {
		t.Fatal("empty target must not invent technologies or services")
	}
	s := Generate(intel, reason, plan, opts(t0))
	found := false
	for _, o := range s.Objectives {
		if o.Kind == ObjectiveInvestigate && strings.Contains(strings.ToLower(o.Area), "target surface") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a target-surface investigation objective, got %+v", s.Objectives)
	}
	if errs := Validate(s).Errors; len(errs) > 0 {
		t.Fatalf("strategy invalid: %v", errs)
	}
}

// 3. New evidence changes the strategy and increments the version.
func TestNewEvidenceChangesStrategy(t *testing.T) {
	intel, reason, plan := planFor(webInput())
	first := Generate(intel, reason, plan, opts(t0))

	nextIn := webInput()
	nextIn.Assets[1].Technologies = append(nextIn.Assets[1].Technologies, "GraphQL")
	nextIn.Assets[1].URL = "https://blog.example/api"
	nextIn.Runs = []RunInput{{ID: 7, ToolID: "kiterunner", Operation: "brute", Target: "https://blog.example", Status: "completed", CreatedAt: t0.Add(time.Minute)}}
	ni, nr, np := planFor(nextIn)

	later := t0.Add(2 * time.Minute)
	second, why, ok := Reassess(&first, ni, nr, np, opts(later), Context{})
	if !ok {
		t.Fatal("new evidence must produce a new version")
	}
	if second.Version != 2 || second.Supersedes != 1 {
		t.Fatalf("version=%d supersedes=%d, want 2/1", second.Version, second.Supersedes)
	}
	if strings.TrimSpace(why) == "" || !strings.Contains(why, ".") {
		t.Fatalf("version reason must explain the change, got %q", why)
	}
	if second.IntelDigest == first.IntelDigest {
		t.Fatal("digest should change when evidence changes")
	}
	// Same input again must not create an endless chain of versions.
	again, _, ok := Reassess(&second, ni, nr, np, opts(later.Add(time.Minute)), Context{})
	if ok || again.Version != 2 {
		t.Fatalf("unchanged evidence must not bump the version (ok=%v version=%d)", ok, again.Version)
	}
}

// 4. Contradictory evidence lowers confidence instead of being ignored.
func TestContradictoryEvidenceUpdatesConfidence(t *testing.T) {
	in := webInput()
	intel := BuildIntelligence(in)
	wp := findProp(intel.Technologies, "WordPress")
	if wp == nil || wp.Verification != ConfirmConfirmed || wp.Confidence < 0.8 {
		t.Fatalf("expected confirmed WordPress, got %+v", wp)
	}
	in.Signals = []Signal{{Kind: PropTechnology, Value: "WordPress", Source: "nuclei run 9", Verification: string(ConfirmContradicted)}}
	after := BuildIntelligence(in)
	wp = findProp(after.Technologies, "WordPress")
	if wp == nil || wp.Verification != ConfirmContradicted {
		t.Fatalf("expected contradicted WordPress, got %+v", wp)
	}
	if wp.Confidence >= 0.8 {
		t.Fatalf("contradicted confidence should drop, got %.2f", wp.Confidence)
	}

	// A false-positive verdict contradicts a finding and removes its priority.
	in2 := webInput()
	in2.Findings = []FindingInput{{ID: 5, Name: "SQL Injection", Severity: "critical", Verification: "false_positive", HasEvidence: true, CreatedAt: t0}}
	i2 := BuildIntelligence(in2)
	if len(i2.Findings) != 1 || !i2.Findings[0].Contradicted {
		t.Fatalf("false positive must be contradicted, got %+v", i2.Findings)
	}
	p := ScoreFinding(i2.Findings[0], nil)
	if p.Confirmed || p.Score >= 40 {
		t.Fatalf("contradicted finding must not score as live risk: %+v", p)
	}
}

func findProp(props []Property, value string) *Property {
	for i := range props {
		if strings.EqualFold(props[i].Value, value) {
			return &props[i]
		}
	}
	return nil
}

// 5. Confirmed findings outrank unverified ones, with an explanation.
func TestConfirmedFindingsChangePriorities(t *testing.T) {
	in := webInput()
	in.Findings = []FindingInput{
		{ID: 1, Name: "Reflected XSS", VulnClass: "xss", Severity: "medium", Verification: "unverified", CreatedAt: t0},
		{ID: 2, Name: "SQL Injection", VulnClass: "sqli", Severity: "medium", Verification: "verified",
			Retest: "reproduced", POE: 3, HasEvidence: true, AssetIDs: []int64{2}, CreatedAt: t0},
	}
	intel := BuildIntelligence(in)
	prios := Prioritize(in, intel)
	if len(prios) < 2 {
		t.Fatalf("expected at least two priorities, got %d", len(prios))
	}
	first := prios[0]
	if first.Key != "finding:2" {
		t.Fatalf("verified finding should rank first, got %s", first.Key)
	}
	if !first.Confirmed {
		t.Fatal("verified finding should be confirmed")
	}
	if !strings.Contains(first.Explanation, "backed by verification") {
		t.Fatalf("explanation must state confirmed exploitability: %q", first.Explanation)
	}
	for _, p := range prios {
		if p.Key == "finding:1" && !strings.Contains(p.Explanation, "theoretical risk") {
			t.Fatalf("unverified finding must say theoretical risk: %q", p.Explanation)
		}
	}
}

func manualStrategy(selected, skipped []advtool.Selection, budget, depth, retries int, createdAt time.Time) Strategy {
	return Strategy{
		ID: "1-v1", Version: 1, TaskID: 1, Status: StatusActive, CreatedAt: createdAt,
		Constraints: Constraints{Budget: budget, MaxDepth: depth, MaxRetries: retries, TimeLimitMinutes: 60},
		Plan:        advtool.ChainPlan{Selected: selected, Skipped: skipped},
		Objectives:  []Objective{{ID: "obj-test", Title: "test", Rationale: "test", ExpectedEvidence: []string{"x"}}},
	}
}

func sel(tool, op string) advtool.Selection {
	return advtool.Selection{ToolID: tool, Operation: op, Status: advtool.StatusSelected, Reasons: []string{"relevant to the observed surface"}}
}

// 6. A completed operation is not selected again without a new justification.
func TestDuplicateExecutionPrevented(t *testing.T) {
	s := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan")}, nil, 5, 8, 1, t0)
	runs := []RunInput{{ID: 1, ToolID: "nuclei_templates", Operation: "scan", Status: "completed", CreatedAt: t0.Add(time.Minute)}}
	d := Decide(s, runs, t0.Add(2*time.Minute))
	if d.Action == "run" {
		t.Fatalf("completed operation must not run again: %+v", d)
	}
	if d.Action != "stop" || !strings.Contains(d.Reason, "Every selected operation") {
		t.Fatalf("expected a stop with an explanation, got %+v", d)
	}
}

// 7. Failures trigger a controlled alternative after the retry limit.
func TestFailedOperationTriggersAlternative(t *testing.T) {
	s := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan"), sel("testssl", "scan")}, nil, 5, 8, 1, t0)
	runs := []RunInput{
		{ID: 1, ToolID: "nuclei_templates", Operation: "scan", Status: "failed", CreatedAt: t0.Add(time.Minute)},
		{ID: 2, ToolID: "nuclei_templates", Operation: "scan", Status: "failed", CreatedAt: t0.Add(2 * time.Minute)},
	}
	d := Decide(s, runs, t0.Add(3*time.Minute))
	if d.Action != "run" || d.ToolID != "testssl" {
		t.Fatalf("expected the alternative operation, got %+v", d)
	}

	// One failure is still within the retry budget and is explained as a retry.
	one := Decide(s, runs[:1], t0.Add(90*time.Second))
	if one.Action != "run" || !strings.Contains(one.Reason, "retry 1 of 1") {
		t.Fatalf("expected a justified retry, got %+v", one)
	}
}

// 8. Budget and depth limits stop autonomous selection.
func TestBudgetAndDepthLimits(t *testing.T) {
	s := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan"), sel("testssl", "scan")}, nil, 1, 8, 1, t0)
	runs := []RunInput{{ID: 1, ToolID: "nuclei_templates", Operation: "scan", Status: "completed", CreatedAt: t0.Add(time.Minute)}}
	d := Decide(s, runs, t0.Add(2*time.Minute))
	if d.Action != "stop" || !strings.Contains(strings.ToLower(d.StopReason), "budget") {
		t.Fatalf("expected a budget stop, got %+v", d)
	}

	s2 := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan"), sel("testssl", "scan")}, nil, 5, 1, 1, t0)
	d2 := Decide(s2, runs, t0.Add(2*time.Minute))
	if d2.Action != "stop" || !strings.Contains(strings.ToLower(d2.StopReason), "depth") {
		t.Fatalf("expected a depth stop, got %+v", d2)
	}
}

// 10. Hydra is never recommended for autonomous dispatch.
func TestOperatorOnlyNeverAutonomous(t *testing.T) {
	skipped := []advtool.Selection{{ToolID: "hydra", Operation: "attack", Status: advtool.StatusOperatorOnly,
		RequiresAuthorization: true, SkipReason: "credentials test requires explicit authorization"}}
	s := manualStrategy(nil, skipped, 5, 8, 1, t0)

	intel, reason, _ := planFor(webInput())
	g := Generate(intel, reason, advtool.ChainPlan{Skipped: skipped}, opts(t0))
	for _, op := range plannedOps(g) {
		if strings.HasPrefix(op, "hydra/") {
			t.Fatalf("hydra must never be planned for autonomous execution: %s", op)
		}
	}
	if len(g.AuthorizationRequirements) == 0 {
		t.Fatal("operator-only capability must be listed as an authorization requirement")
	}
	d := Decide(s, nil, t0.Add(time.Minute))
	if d.Action != "await_approval" {
		t.Fatalf("expected await_approval, got %+v", d)
	}
	if len(d.Approvals) != 1 || d.Approvals[0].ToolID != "hydra" {
		t.Fatalf("expected a hydra approval checkpoint, got %+v", d.Approvals)
	}
}

// 12. Pause/resume/cancel state machine and its effect on selection.
func TestPauseResumeCancel(t *testing.T) {
	s := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan")}, nil, 5, 8, 1, t0)
	paused, err := Transition(s, "pause", t0.Add(time.Minute))
	if err != nil || paused.Status != StatusPaused {
		t.Fatalf("pause: %v status=%s", err, paused.Status)
	}
	if d := Decide(paused, nil, t0.Add(2*time.Minute)); d.Action != "paused" {
		t.Fatalf("paused strategy must not select work: %+v", d)
	}
	if _, err := Transition(paused, "pause", t0.Add(2*time.Minute)); err == nil {
		t.Fatal("pausing twice must be refused")
	}
	resumed, err := Transition(paused, "resume", t0.Add(3*time.Minute))
	if err != nil || resumed.Status != StatusActive {
		t.Fatalf("resume: %v status=%s", err, resumed.Status)
	}
	if d := Decide(resumed, nil, t0.Add(4*time.Minute)); d.Action != "run" {
		t.Fatalf("resumed strategy should select work: %+v", d)
	}
	cancelled, err := Transition(resumed, "cancel", t0.Add(5*time.Minute))
	if err != nil || cancelled.Status != StatusCancelled {
		t.Fatalf("cancel: %v status=%s", err, cancelled.Status)
	}
	if d := Decide(cancelled, nil, t0.Add(6*time.Minute)); d.Action != "stop" {
		t.Fatalf("cancelled strategy must stop: %+v", d)
	}
	if _, err := Transition(cancelled, "resume", t0.Add(7*time.Minute)); err == nil {
		t.Fatal("resuming a cancelled strategy must be refused")
	}
}

// 14. Invalid or fabricated LLM decisions are rejected without mutating state.
func TestInvalidEnrichmentRejected(t *testing.T) {
	intel, reason, plan := planFor(webInput())
	base := Generate(intel, reason, plan, opts(t0))

	cases := []EnrichResult{
		{Summary: "Confirmed vulnerability: SQL injection on the login form."},
		{Summary: "Next step is metasploit/exploit to gain a shell."},
		{Summary: "Run metasploit/backdoor against the login endpoint."},
		{Summary: "The reported finding 99 is verified."},
		{Objectives: []EnrichObjective{{Title: "Check Redis", Area: "Redis on port 6379", Rationale: "invented service"}}},
		{Rationale: map[string]string{"obj-does-not-exist": "because"}},
	}
	for i, c := range cases {
		got, rejects := ApplyEnrichment(base, intel, c)
		if len(rejects) == 0 {
			t.Fatalf("case %d should be rejected: %+v", i, c)
		}
		if got.Enriched || got.Reasoning.Narrative != "" {
			t.Fatalf("case %d mutated the deterministic strategy", i)
		}
	}

	// A grounded enrichment is accepted and only adds narrative/rationale.
	ok := EnrichResult{
		Summary:   "The target is a WordPress site behind nginx; confirm the authentication boundary next.",
		Rationale: map[string]string{"obj-scan": "The observed WordPress version family has known template coverage."},
	}
	got, rejects := ApplyEnrichment(base, intel, ok)
	if len(rejects) > 0 {
		t.Fatalf("grounded enrichment rejected: %v", rejects)
	}
	if !got.Enriched || got.Reasoning.Narrative == "" {
		t.Fatal("grounded enrichment should be applied")
	}
	if len(got.Objectives) != len(base.Objectives) {
		t.Fatal("enrichment must not add objectives unless an area is recorded")
	}
	if len(got.Plan.Selected) != len(base.Plan.Selected) || got.Constraints != base.Constraints {
		t.Fatal("enrichment must never change the plan or constraints")
	}
}

// 15. The decision cycle terminates at its stop conditions.
func TestDecisionCycleTerminates(t *testing.T) {
	s := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan"), sel("testssl", "scan")}, nil, 2, 4, 1, t0)
	var runs []RunInput
	now := t0
	for i := 0; i < 10; i++ {
		d := Decide(s, runs, now)
		if d.Action != "run" {
			if d.Action != "stop" {
				t.Fatalf("unexpected action in cycle: %+v", d)
			}
			if strings.TrimSpace(d.StopReason) == "" {
				t.Fatal("stop must carry a reason")
			}
			return
		}
		runs = append(runs, RunInput{ID: int64(i + 1), ToolID: d.ToolID, Operation: d.Operation,
			Status: "completed", CreatedAt: now})
		now = now.Add(time.Minute)
	}
	t.Fatal("decision cycle did not terminate")
}

// Time limit is a stop condition even with work remaining.
func TestTimeLimitStops(t *testing.T) {
	s := manualStrategy([]advtool.Selection{sel("nuclei_templates", "scan")}, nil, 5, 8, 1, t0)
	d := Decide(s, nil, t0.Add(61*time.Minute))
	if d.Action != "stop" || !strings.Contains(strings.ToLower(d.StopReason), "time limit") {
		t.Fatalf("expected a time-limit stop, got %+v", d)
	}
}
