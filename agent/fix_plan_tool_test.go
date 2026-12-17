package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/attackgraph"
	"github.com/Autumn-27/artex/remediation"
	actool "github.com/Autumn-27/norma/tool"
)

func callFixPlan(t *testing.T, ts *ToolSet, raw string) actool.Result {
	t.Helper()
	res, err := ts.fixPlan().Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	return res
}

func TestFixPlanSeededForPlanningAgents(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(tools []actool.CoreTool) bool {
		for _, tool := range tools {
			if tool.Name() == fixPlanToolName {
				return true
			}
		}
		return false
	}
	if !has(ts.PlannerTools()) || !has(ts.MainAgentTools()) {
		t.Fatal("fix_plan is missing from the planner/mainagent tool sets")
	}
	var seed *ToolSeed
	bound := map[string]bool{}
	seeds := BuiltinToolSeeds()
	for i := range seeds {
		s := seeds[i]
		if s.Key != fixPlanToolName {
			continue
		}
		seed = &s
		for _, a := range s.Agents {
			bound[a] = true
		}
	}
	if seed == nil || strings.TrimSpace(seed.Desc) == "" || len(seed.Schema) == 0 {
		t.Fatal("fix_plan seed is missing a description or schema")
	}
	for _, a := range []string{"planner", "mainagent", "pentest"} {
		if !bound[a] {
			t.Errorf("fix_plan is not bound to %s by default (bindings %v)", a, seed.Agents)
		}
	}
	if bound["worker"] {
		t.Error("fix_plan should not be a worker default: it is a planning tool")
	}
}

func TestFixPlanOrdersRetestAwareActions(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	ts.SetAttackGraphLoader(func(taskID int64) (*attackgraph.Input, error) {
		if taskID != 42 {
			t.Errorf("loader task = %d, want the current task 42", taskID)
		}
		return attackGraphFixture(), nil
	})
	res := callFixPlan(t, ts, `{"include_skipped":true}`)
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	var out remediation.Result
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if len(out.Actions) != 2 {
		t.Fatalf("actions = %+v, want the SQLi and XSS groups", out.Actions)
	}
	var sql, xss *remediation.Action
	for i := range out.Actions {
		switch {
		case containsID(out.Actions[i].Findings, 101):
			sql = &out.Actions[i]
		case containsID(out.Actions[i].Findings, 102):
			xss = &out.Actions[i]
		}
	}
	if sql == nil || xss == nil {
		t.Fatalf("actions = %+v, want one per verified and unverified finding", out.Actions)
	}
	if sql.Order != 1 || xss.Order != 2 {
		t.Fatalf("orders = %d/%d, want the verified SQLi plan first", sql.Order, xss.Order)
	}
	if sql.Status != remediation.StatusPending || xss.Status != remediation.StatusPending {
		t.Fatalf("statuses = %s/%s, want pending_retest without retests", sql.Status, xss.Status)
	}
	if sql.CompromisedPathsClosed == 0 || xss.HypothesisPathsClosed == 0 {
		t.Fatalf("coverage = %d compromised / %d hypothesis, want both represented",
			sql.CompromisedPathsClosed, xss.HypothesisPathsClosed)
	}
	if len(out.Skipped) != 1 || out.Skipped[0].FindingID != 103 {
		t.Fatalf("skipped = %+v, want the disposed finding 103", out.Skipped)
	}
	if strings.Contains(res.Flatten(), `"verified_fixed"`) {
		t.Fatal("plan claimed a verified fix without a completed retest")
	}

	quiet := callFixPlan(t, ts, `{}`)
	var noSkipped remediation.Result
	if err := json.Unmarshal([]byte(quiet.Flatten()), &noSkipped); err != nil {
		t.Fatalf("quiet result is not JSON: %v", err)
	}
	if noSkipped.Skipped != nil {
		t.Fatalf("skipped = %+v, want omitted by default", noSkipped.Skipped)
	}
}

func TestFixPlanToolTaskSelection(t *testing.T) {
	ts := NewToolSet(nil, "pentest")
	var got int64
	ts.SetAttackGraphLoader(func(taskID int64) (*attackgraph.Input, error) {
		got = taskID
		in := attackGraphFixture()
		in.TaskID = taskID
		return in, nil
	})
	res := callFixPlan(t, ts, `{"task_id":77}`)
	if res.IsError {
		t.Fatalf("cross-task plan refused: %s", res.Flatten())
	}
	if got != 77 {
		t.Fatalf("loader task = %d, want the requested 77", got)
	}

	res = callFixPlan(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "needs a task") {
		t.Fatalf("result = %+v, want a task requirement outside any task", res)
	}
}

func TestFixPlanToolWithoutStore(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	res := callFixPlan(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "asset store") {
		t.Fatalf("result = %+v, want an unavailable-store error", res)
	}
}

func containsID(list []int64, id int64) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}
