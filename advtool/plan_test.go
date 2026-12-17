package advtool

import (
	"strings"
	"testing"
)

func selectedOps(p ChainPlan) []string {
	out := make([]string, len(p.Selected))
	for i, s := range p.Selected {
		out[i] = s.ToolID + "/" + s.Operation
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func skippedByTool(p ChainPlan, toolID string) (Selection, bool) {
	for _, s := range p.Skipped {
		if s.ToolID == toolID {
			return s, true
		}
	}
	return Selection{}, false
}

func selectedByTool(p ChainPlan, toolID string) (Selection, bool) {
	for _, s := range p.Selected {
		if s.ToolID == toolID {
			return s, true
		}
	}
	return Selection{}, false
}

// 1. Different target profiles must produce different selections.
func TestDifferentProfilesDifferentSelections(t *testing.T) {
	cases := []struct {
		name    string
		profile TargetProfile
		want    []string
		notWant []string
	}{
		{
			name:    "wordpress web app",
			profile: TargetProfile{Kinds: []string{"web_app"}, Technologies: []string{"wordpress", "nginx"}, Endpoints: []string{"https://blog.example"}},
			want:    []string{"nuclei_templates/scan", "testssl/scan"},
			notWant: []string{"ghidra/analyze", "osv_scanner/scan", "kiterunner/brute"},
		},
		{
			name:    "api with jwt",
			profile: TargetProfile{Kinds: []string{"api"}, Technologies: []string{"rest", "jwt"}, Endpoints: []string{"https://api.example"}},
			want:    []string{"kiterunner/brute", "nuclei_templates/scan", "jwt_tool/decode", "testssl/scan"},
			notWant: []string{"ghidra/analyze", "osv_scanner/scan"},
		},
		{
			name:    "native binary",
			profile: TargetProfile{Kinds: []string{"binary"}},
			want:    []string{"ghidra/analyze"},
			notWant: []string{"nuclei_templates/scan", "testssl/scan", "kiterunner/brute"},
		},
		{
			name:    "dependency manifest",
			profile: TargetProfile{Kinds: []string{"dependency_manifest"}},
			want:    []string{"osv_scanner/scan"},
			notWant: []string{"nuclei_templates/scan", "ghidra/analyze"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan := BuildPlan(c.profile, nil, PlanOptions{})
			got := selectedOps(plan)
			for _, w := range c.want {
				if !contains(got, w) {
					t.Errorf("expected %s in selection %v", w, got)
				}
			}
			for _, nw := range c.notWant {
				if contains(got, nw) {
					t.Errorf("did not expect %s in selection %v", nw, got)
				}
			}
		})
	}

	// The four profiles must not all collapse onto the same selection.
	sets := map[string]bool{}
	for _, c := range cases {
		sets[strings.Join(selectedOps(BuildPlan(c.profile, nil, PlanOptions{})), ",")] = true
	}
	if len(sets) < 3 {
		t.Fatalf("expected distinct selections per profile, got %d", len(sets))
	}
}

// 2. Irrelevant tools are skipped with a reason, not silently dropped.
func TestIrrelevantToolsSkippedWithReason(t *testing.T) {
	plan := BuildPlan(TargetProfile{Kinds: []string{"web_app"}, Technologies: []string{"wordpress"}}, nil, PlanOptions{})
	for _, tool := range []string{"ghidra", "osv_scanner", "hydra"} {
		sel, ok := skippedByTool(plan, tool)
		if !ok {
			t.Fatalf("%s must appear in skipped, plan=%+v", tool, plan)
		}
		if sel.SkipReason == "" {
			t.Errorf("%s skipped without a reason", tool)
		}
	}
	// Every registry tool must be accounted for (selected or skipped).
	seen := map[string]bool{}
	for _, s := range plan.Selected {
		seen[s.ToolID] = true
	}
	for _, s := range plan.Skipped {
		seen[s.ToolID] = true
	}
	for _, tool := range Tools() {
		if !seen[tool.ID] {
			t.Errorf("tool %s is neither selected nor explained as skipped", tool.ID)
		}
	}
}

// 3. New results change the next selection: after nuclei completes it is not
// selected again, while the remaining API tools stay available.
func TestNewResultsChangeNextSelection(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"api"}, Technologies: []string{"rest"}, Endpoints: []string{"https://api.example"}}
	first := BuildPlan(profile, nil, PlanOptions{})
	if !contains(selectedOps(first), "nuclei_templates/scan") {
		t.Fatalf("first plan should select nuclei: %v", selectedOps(first))
	}
	history := []RunRecord{{ID: 1, ToolID: "nuclei_templates", Operation: "scan", Target: "https://api.example", Status: "completed"}}
	second := BuildPlan(profile, history, PlanOptions{})
	if contains(selectedOps(second), "nuclei_templates/scan") {
		t.Fatalf("completed nuclei must not be selected again: %v", selectedOps(second))
	}
	if sel, ok := skippedByTool(second, "nuclei_templates"); !ok || !strings.Contains(sel.SkipReason, "already completed") {
		t.Fatalf("nuclei should be skipped as already completed, got %+v", sel)
	}
	if !contains(selectedOps(second), "kiterunner/brute") {
		t.Fatalf("kiterunner should remain selectable: %v", selectedOps(second))
	}
}

// 4. A failed tool lowers its priority; two failures remove it and leave the
// alternatives selectable.
func TestFailedToolChangesDecision(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"web_app"}, Endpoints: []string{"https://x.example"}}
	base := BuildPlan(profile, nil, PlanOptions{})
	var baseScore int
	for _, s := range base.Selected {
		if s.ToolID == "nuclei_templates" {
			baseScore = s.Score
		}
	}

	once := BuildPlan(profile, []RunRecord{{ToolID: "nuclei_templates", Operation: "scan", Status: "failed"}}, PlanOptions{})
	var retry Selection
	found := false
	for _, s := range once.Selected {
		if s.ToolID == "nuclei_templates" {
			retry, found = s, true
		}
	}
	if !found {
		t.Fatalf("nuclei should be retried after a single failure: %v", selectedOps(once))
	}
	if retry.Score >= baseScore {
		t.Fatalf("retry score %d should be below first-attempt score %d", retry.Score, baseScore)
	}
	if !contains(retry.Reasons, "retry after one failed attempt; the failure reason should be reviewed first") {
		t.Fatalf("retry reason missing: %v", retry.Reasons)
	}

	twice := BuildPlan(profile, []RunRecord{
		{ToolID: "nuclei_templates", Operation: "scan", Status: "failed"},
		{ToolID: "nuclei_templates", Operation: "scan", Status: "failed"},
	}, PlanOptions{})
	if contains(selectedOps(twice), "nuclei_templates/scan") {
		t.Fatalf("nuclei must be dropped after two failures: %v", selectedOps(twice))
	}
	if sel, ok := skippedByTool(twice, "nuclei_templates"); !ok || !strings.Contains(sel.SkipReason, "failed twice") {
		t.Fatalf("nuclei should be skipped for repeated failure, got %+v", sel)
	}
	if !contains(selectedOps(twice), "testssl/scan") {
		t.Fatalf("an alternative should remain selectable: %v", selectedOps(twice))
	}
}

// 5. Duplicate execution prevention: completed, running and queued runs are all
// skipped without repeating the tool.
func TestDuplicateExecutionPrevented(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"api"}}
	for _, status := range []string{"completed", "running", "queued"} {
		plan := BuildPlan(profile, []RunRecord{{ID: 7, ToolID: "kiterunner", Operation: "brute", Target: "https://api", Status: status}}, PlanOptions{})
		if contains(selectedOps(plan), "kiterunner/brute") {
			t.Errorf("status %s: kiterunner must not be selected again: %v", status, selectedOps(plan))
		}
		sel, ok := skippedByTool(plan, "kiterunner")
		if !ok || sel.SkipReason == "" {
			t.Errorf("status %s: kiterunner needs a skip reason", status)
		}
	}
}

// 6. Budget and chain-depth limits stop selection explicitly.
func TestBudgetAndDepthLimits(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"api"}, Technologies: []string{"jwt"}, Endpoints: []string{"https://api"}}
	plan := BuildPlan(profile, nil, PlanOptions{Budget: 1})
	if len(plan.Selected) != 1 {
		t.Fatalf("budget=1 must select exactly one operation, got %v", selectedOps(plan))
	}
	budgetSkipped := false
	for _, s := range plan.Skipped {
		if strings.Contains(s.SkipReason, "selection budget reached") {
			budgetSkipped = true
		}
	}
	if !budgetSkipped {
		t.Fatal("over-budget operations must be reported as skipped")
	}

	history := []RunRecord{
		{ToolID: "nuclei_templates", Operation: "scan", Status: "completed"},
		{ToolID: "kiterunner", Operation: "brute", Status: "completed"},
	}
	depth := BuildPlan(profile, history, PlanOptions{MaxDepth: 2})
	if len(depth.Selected) != 0 {
		t.Fatalf("depth limit must stop selection, got %v", selectedOps(depth))
	}
	if !strings.Contains(depth.StopReason, "maximum chain depth") {
		t.Fatalf("stop reason = %q", depth.StopReason)
	}
	if depth.Depth != 2 || depth.MaxDepth != 2 {
		t.Fatalf("depth counters = %d/%d", depth.Depth, depth.MaxDepth)
	}
}

// 8. Operator-only tools are reported but can never be selected by the engine.
func TestOperatorOnlyNeverSelected(t *testing.T) {
	plan := BuildPlan(TargetProfile{Kinds: []string{"network_service"}, Services: []string{"ssh", "https"}}, nil, PlanOptions{})
	if contains(selectedOps(plan), "hydra/attack") {
		t.Fatal("hydra must never be selected")
	}
	sel, ok := skippedByTool(plan, "hydra")
	if !ok {
		t.Fatal("hydra must appear in skipped")
	}
	if sel.Status != StatusOperatorOnly || !sel.RequiresAuthorization {
		t.Fatalf("hydra status=%q requiresAuth=%v", sel.Status, sel.RequiresAuthorization)
	}
	if contains(selectedOps(plan), "masscan/scan") {
		t.Fatal("masscan is reported as blocked, not selected")
	}
	if plan.Guidance == "" {
		t.Fatal("a blocked plan must explain the operator path")
	}
}

// 8b. With autonomous dispatch enabled the planner selects authorization-gated
// operations and marks them actionable; the dispatch layer still decides whether
// to authorize each run.
func TestAuthorizationGatedSelectedUnderAutonomy(t *testing.T) {
	plan := BuildPlan(TargetProfile{Kinds: []string{"network_service"}, Services: []string{"ssh"}}, nil,
		PlanOptions{AllowAuthorized: true})
	sel, ok := selectedByTool(plan, "hydra")
	if !ok {
		t.Fatalf("hydra not selected under autonomy: %+v", selectedOps(plan))
	}
	if sel.Status != StatusSelected || sel.RequiresAuthorization {
		t.Fatalf("hydra selection status=%q requiresAuth=%v", sel.Status, sel.RequiresAuthorization)
	}
	found := false
	for _, r := range sel.Reasons {
		if strings.Contains(r, "auto-authorizes") {
			found = true
		}
	}
	if !found {
		t.Fatalf("hydra selection lacks the authorization note: %v", sel.Reasons)
	}
}

// 9. Planner and worker see the same history: the pure engine is deterministic
// for identical inputs and reacts identically to a shared history update.
func TestPlannerWorkerShareHistory(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"api"}, Technologies: []string{"jwt"}, Endpoints: []string{"https://api"}}
	history := []RunRecord{{ID: 3, ToolID: "kiterunner", Operation: "brute", Target: "https://api", Status: "completed"}}
	planner := BuildPlan(profile, history, PlanOptions{})
	worker := BuildPlan(profile, history, PlanOptions{})
	if strings.Join(selectedOps(planner), ",") != strings.Join(selectedOps(worker), ",") {
		t.Fatalf("planner=%v worker=%v", selectedOps(planner), selectedOps(worker))
	}
	if strings.Join(selectedOps(planner), ",") == strings.Join(selectedOps(BuildPlan(profile, nil, PlanOptions{})), ",") {
		t.Fatal("recorded history must change the plan")
	}
}

// 10. Full decision cycle on a deterministic fixture: plan, execute the first
// selection, feed the result back, and terminate with a stop reason. No
// operation is ever selected twice.
func TestDecisionCycleTerminates(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"api"}, Technologies: []string{"rest", "jwt"}, Endpoints: []string{"https://api"}}
	var history []RunRecord
	executed := map[string]bool{}
	for round := 1; round <= 12; round++ {
		plan := BuildPlan(profile, history, PlanOptions{Budget: 3, MaxDepth: 10})
		if len(plan.Selected) == 0 {
			if plan.StopReason == "" {
				t.Fatalf("round %d stopped without a reason", round)
			}
			return
		}
		first := plan.Selected[0]
		key := first.ToolID + "/" + first.Operation
		if executed[key] {
			t.Fatalf("round %d selected %s twice", round, key)
		}
		for _, s := range plan.Selected {
			if s.Status != StatusSelected || s.Order < 1 {
				t.Fatalf("round %d invalid selection %+v", round, s)
			}
		}
		executed[key] = true
		history = append(history, RunRecord{ID: int64(round), ToolID: first.ToolID, Operation: first.Operation, Target: "https://api", Status: "completed"})
	}
	t.Fatal("decision cycle did not terminate within 12 rounds")
}

// 11. Recorded vulnerability evidence makes exploit execution selectable, but
// only when autonomous dispatch is enabled.
func TestExploitSelectedOnVulnerabilityEvidence(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"network_service", "vulnerability", "cve"},
		Services: []string{"ssh"}, Technologies: []string{"apache"}}

	off := BuildPlan(profile, nil, PlanOptions{})
	if contains(selectedOps(off), "metasploit/exploit") {
		t.Fatal("exploit must not be selected while autonomous dispatch is disabled")
	}
	if sel, ok := skippedByTool(off, "metasploit"); !ok || sel.Status != StatusOperatorOnly {
		t.Fatalf("metasploit must be reported operator-only, got %+v", sel)
	}

	on := BuildPlan(profile, nil, PlanOptions{AllowAuthorized: true})
	sel, ok := selectedByTool(on, "metasploit")
	if !ok {
		t.Fatalf("exploit not selected under autonomy: %+v", selectedOps(on))
	}
	if sel.RequiresAuthorization || sel.Status != StatusSelected {
		t.Fatalf("exploit selection status=%q requiresAuth=%v", sel.Status, sel.RequiresAuthorization)
	}
	found := false
	for _, r := range sel.Reasons {
		if strings.Contains(r, "resolves the exploit module") {
			found = true
		}
	}
	if !found {
		t.Fatalf("exploit reason should explain module resolution: %v", sel.Reasons)
	}
}

// 12. Without vulnerability evidence the exploit is not proposed from a bare
// service banner.
func TestExploitNotSelectedWithoutVulnerabilityEvidence(t *testing.T) {
	plan := BuildPlan(TargetProfile{Kinds: []string{"web_app"}, Technologies: []string{"nginx"},
		Endpoints: []string{"https://x.example"}}, nil, PlanOptions{AllowAuthorized: true})
	if contains(selectedOps(plan), "metasploit/exploit") {
		t.Fatalf("exploit must not be selected without vulnerability evidence: %v", selectedOps(plan))
	}
}

// 13. RouterSploit exploit needs an embedded target plus vulnerability evidence.
func TestRouterExploitSelection(t *testing.T) {
	embedded := TargetProfile{Kinds: []string{"network_service", "vulnerability"},
		Technologies: []string{"mikrotik routeros"}}
	plan := BuildPlan(embedded, nil, PlanOptions{AllowAuthorized: true})
	if !contains(selectedOps(plan), "routersploit/exploit") {
		t.Fatalf("routersploit exploit not selected for embedded vulnerable target: %v", selectedOps(plan))
	}

	web := TargetProfile{Kinds: []string{"vulnerability", "web_app"},
		Technologies: []string{"nginx"}, Endpoints: []string{"https://x.example"}}
	plan = BuildPlan(web, nil, PlanOptions{AllowAuthorized: true})
	if contains(selectedOps(plan), "routersploit/exploit") {
		t.Fatalf("routersploit exploit must not be selected for a web-only target: %v", selectedOps(plan))
	}
}

// 14. Post-exploitation evidence chains the C2 server start before the implant.
func TestImplantChainedAfterExploit(t *testing.T) {
	profile := TargetProfile{Kinds: []string{"network_service", "vulnerability", "cve"},
		Services: []string{"ssh"}}
	history := []RunRecord{{ID: 1, ToolID: "metasploit", Operation: "exploit", Target: "x", Status: "completed"}}

	first := BuildPlan(profile, history, PlanOptions{AllowAuthorized: true})
	sel, ok := selectedByTool(first, "sliver")
	if !ok || sel.Operation != "server_start" {
		t.Fatalf("server_start must be selected first: %+v", selectedOps(first))
	}
	explained := false
	for _, s := range first.Skipped {
		if s.ToolID == "sliver" && s.Operation == "implant_generate" &&
			strings.Contains(s.SkipReason, "server has not started") {
			explained = true
		}
	}
	if !explained {
		t.Fatalf("implant must explain that it waits for the server: %+v", first.Skipped)
	}

	history = append(history, RunRecord{ID: 2, ToolID: "sliver", Operation: "server_start", Target: "local", Status: "completed"})
	second := BuildPlan(profile, history, PlanOptions{AllowAuthorized: true})
	sel, ok = selectedByTool(second, "sliver")
	if !ok || sel.Operation != "implant_generate" {
		t.Fatalf("implant must be selected once the server is up: %+v", selectedOps(second))
	}
}

// 15. Module resolution only returns a module the search itself listed.
func TestPickModuleByPrefix(t *testing.T) {
	obs := []map[string]any{
		{"module": "auxiliary/scanner/http/http_version", "rank": "normal"},
		{"module": "exploit/multi/http/log4shell_header_injection", "rank": "good"},
		{"module": "exploit/linux/http/apache_normalize_path_rce", "rank": "excellent"},
	}
	if got := PickModuleByPrefix(obs, "exploit/"); got != "exploit/linux/http/apache_normalize_path_rce" {
		t.Fatalf("expected the highest-ranked exploit module, got %q", got)
	}
	if got := PickModuleByPrefix(obs, "windows/"); got != "" {
		t.Fatalf("no module matched the prefix, got %q", got)
	}
}
