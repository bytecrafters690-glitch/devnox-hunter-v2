package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
)

// The plan endpoint is the dashboard's read-only view of the same decision the
// agent receives. It must never execute a tool, and an operation marked as
// requiring authorization must never be presented as actionable.
func TestTaskAdvancedPlanEndpoint(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})

	code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/advanced-tools/plan", "")
	if code != 200 {
		t.Fatalf("plan: %d (%v)", code, body)
	}
	plan, _ := body["plan"].(map[string]any)
	if plan == nil {
		t.Fatalf("no plan in %v", body)
	}
	for _, key := range []string{"selected", "skipped", "budget", "max_depth", "depth", "executed"} {
		if _, ok := plan[key]; !ok {
			t.Fatalf("plan lacks %q: %v", key, plan)
		}
	}
	for _, raw := range plan["selected"].([]any) {
		sel, _ := raw.(map[string]any)
		if auth, _ := sel["requires_authorization"].(bool); auth {
			t.Fatalf("selected operation requires authorization: %v", sel)
		}
	}

	// An unknown task is a 404, never a plan over another task's data.
	if code, _ := g.do(t, "GET", "/api/tasks/999999999/advanced-tools/plan", ""); code != 404 {
		t.Fatalf("unknown task plan: got %d, want 404", code)
	}
}

// With autonomous execution disabled, authorization-gated and privilege-only
// operations are reported as skipped with the reason and are never placed in
// the actionable selection even when their signal matches.
func TestAdvancedPlanFlagsOperatorAndPrivilegeTools(t *testing.T) {
	g := newGateServer(t)
	g.s.runtime.cfg.AutonomousExecution = false
	task := g.newTask(t, db.TaskCreateOptions{})
	profile := json.RawMessage(`{"kinds":["network_service"],"services":["ssh"]}`)

	out, err := g.s.AdvancedPlan(context.Background(), taskIDInt(task), profile)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	plan, ok := out.(advtool.ChainPlan)
	if !ok {
		t.Fatalf("plan type %T", out)
	}

	var hydra, masscan *advtool.Selection
	for i := range plan.Skipped {
		switch plan.Skipped[i].ToolID {
		case "hydra":
			hydra = &plan.Skipped[i]
		case "masscan":
			masscan = &plan.Skipped[i]
		}
	}
	if hydra == nil || hydra.Status != advtool.StatusOperatorOnly {
		t.Fatalf("hydra not reported as operator_only: %+v", hydra)
	}
	if !strings.Contains(hydra.SkipReason, "operator-only") {
		t.Fatalf("hydra skip reason = %q", hydra.SkipReason)
	}
	if masscan == nil || masscan.Status != advtool.StatusBlocked || !masscan.RequiresPrivilege {
		t.Fatalf("masscan not reported as privilege-blocked: %+v", masscan)
	}
	for _, sel := range plan.Selected {
		if sel.ToolID == "hydra" || sel.ToolID == "masscan" {
			t.Fatalf("%s %s reached the actionable selection", sel.ToolID, sel.Operation)
		}
	}
}

// With autonomous execution enabled (the default), an authorization-gated
// operation is actionable: the dispatcher auto-authorizes the run, so the plan
// no longer marks it as requiring operator authorization.
func TestAdvancedPlanSelectsAuthorizationGatedUnderAutonomy(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	out, err := g.s.AdvancedPlan(context.Background(), taskIDInt(task),
		json.RawMessage(`{"kinds":["network_service"],"services":["ssh"]}`))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	plan := out.(advtool.ChainPlan)
	var hydra *advtool.Selection
	for i := range plan.Selected {
		if plan.Selected[i].ToolID == "hydra" {
			hydra = &plan.Selected[i]
		}
	}
	if hydra == nil {
		t.Fatalf("hydra is not actionable under autonomous execution: %+v", plan.Selected)
	}
	if hydra.RequiresAuthorization {
		t.Fatalf("hydra selection still requires dashboard authorization: %+v", hydra)
	}
}

// A run dispatched through the worker-facing runner lands in tool_runs, and the
// planner-facing plan reads that same table: the two agents share one history,
// so a completed operation is not selected again.
func TestAdvancedPlanAndHistoryShareTaskRuns(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	if _, err := g.s.RunAdvancedTool(ctx, id, "jwt_tool", "decode",
		json.RawMessage(`{"token":"`+sampleJWT()+`"}`)); err != nil {
		t.Fatalf("run jwt decode: %v", err)
	}

	histAny, err := g.s.AdvancedHistory(ctx, id, 50)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	hist, _ := histAny.(map[string]any)
	if n, _ := hist["count"].(int); n < 1 {
		t.Fatalf("history count = %v, want the completed run", hist["count"])
	}

	out, err := g.s.AdvancedPlan(ctx, id, json.RawMessage(`{"kinds":["web_app"],"technologies":["jwt"]}`))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	plan := out.(advtool.ChainPlan)
	if plan.Executed < 1 {
		t.Fatalf("plan executed = %d, want the shared history", plan.Executed)
	}
	var decodeSkipped bool
	for _, sel := range plan.Skipped {
		if sel.ToolID == "jwt_tool" && sel.Operation == "decode" {
			decodeSkipped = sel.Status == advtool.StatusSkipped && strings.Contains(sel.SkipReason, "completed")
		}
	}
	if !decodeSkipped {
		t.Fatalf("jwt_tool/decode was not skipped as already completed: %+v", plan.Skipped)
	}
}

// The target gate is the authorization moment for advanced-tool traffic. With
// the gate on and the host not approved, the agent-facing runner must refuse
// before anything is persisted or launched.
func TestAdvancedRunTargetGateBlocksUnapprovedHost(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{
		TargetGate: &on,
		InterceptRules: []db.TaskInterceptRuleInput{{
			Enabled: true, Action: "block", Kind: "exact_domain",
			Pattern: "unapproved.example", Note: "plan test",
		}},
	})

	_, err := g.s.RunAdvancedTool(context.Background(), taskIDInt(task), "nuclei_templates", "scan",
		json.RawMessage(`{"targets":["https://unapproved.example"]}`))
	if err == nil {
		t.Fatal("the target gate let an unapproved host through")
	}
	if msg := strings.ToLower(err.Error()); !strings.Contains(msg, "block") && !strings.Contains(msg, "approval") {
		t.Fatalf("refusal does not name the gate: %v", err)
	}

	runs, lerr := g.m.pg.ListToolRuns(context.Background(), taskIDInt(task), "nuclei_templates", 10)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(runs) != 0 {
		t.Fatalf("a refused run was persisted: %+v", runs)
	}
}

// The stored schema advertises the new actions so both existing databases and
// the agent see plan/history; seeding must not replace the schema.
func TestAdvancedToolSchemaAdvertisesPlanActions(t *testing.T) {
	g := newGateServer(t)
	var raw []byte
	if err := g.m.pg.QueryRow(`SELECT schema FROM tools WHERE key='advanced_tool' AND system`).Scan(&raw); err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var stored struct {
		Properties struct {
			Action struct {
				Enum []string `json:"enum"`
			} `json:"action"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("schema json: %v (%s)", err, raw)
	}
	have := map[string]bool{}
	for _, v := range stored.Properties.Action.Enum {
		have[v] = true
	}
	for _, want := range []string{"list", "health", "run", "plan", "history"} {
		if !have[want] {
			t.Fatalf("advanced_tool action enum lacks %q: %v", want, stored.Properties.Action.Enum)
		}
	}
}
