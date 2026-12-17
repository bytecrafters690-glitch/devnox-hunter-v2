package advtool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestBrowserRegistryAndPlan(t *testing.T) {
	tool, ok := Find("browser")
	if !ok || !tool.DefaultEnabled {
		t.Fatal("browser tool must be registered and enabled by default")
	}
	op, ok := tool.FindOperation("run")
	if !ok || !op.AgentAllowed || !op.RequiresAuthorization || op.Kind != KindNetwork {
		t.Fatalf("unexpected browser operation: %+v", op)
	}
	inv, err := Plan(tool, "run", json.RawMessage(`{"target_url":"https://example.test/app","mode":"headless","max_pages":20,"max_actions":100,"max_minutes":10,"checks":["headers","forms"],"user_agent":"DEVNOX browser test","ignore_https_errors":false}`), PlanEnv{})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Delegate != "browser" || inv.Parser != "browser" || inv.Target != "https://example.test/app" || len(inv.Argv) != 0 {
		t.Fatalf("unexpected browser invocation: %+v", inv)
	}
}

func TestBrowserPlanRejectsInvalidInput(t *testing.T) {
	tool, _ := Find("browser")
	for _, input := range []string{
		`{}`,
		`{"target_url":"not-a-url"}`,
		`{"target_url":"ftp://example.test/"}`,
		`{"target_url":"https://user:password@example.test/"}`,
		`{"target_url":"https://example.test/","mode":"headed"}`,
		`{"target_url":"https://example.test/","mode":1}`,
		`{"target_url":"https://example.test/","max_pages":0}`,
		`{"target_url":"https://example.test/","max_pages":101}`,
		`{"target_url":"https://example.test/","max_actions":1001}`,
		`{"target_url":"https://example.test/","max_minutes":121}`,
		`{"target_url":"https://example.test/","action_delay_ms":5001}`,
		`{"target_url":"https://example.test/","viewport_width":319}`,
		`{"target_url":"https://example.test/","viewport_height":1081}`,
		`{"target_url":"https://example.test/","checks":["xss"]}`,
		`{"target_url":"https://example.test/","checks":["headers","headers"]}`,
		`{"target_url":"https://example.test/","checks":"headers"}`,
		`{"target_url":"https://example.test/","user_agent":"bad\nagent"}`,
		`{"target_url":"https://example.test/","ignore_https_errors":"yes"}`,
		`{"target_url":"https://example.test/","javascript":"alert(1)"}`,
	} {
		if _, err := Plan(tool, "run", json.RawMessage(input), PlanEnv{}); err == nil {
			t.Errorf("browser plan accepted invalid input %s", input)
		}
	}
}

func TestBrowserRunnerAuthorizationAndDelegate(t *testing.T) {
	calls := 0
	runner := &Runner{Delegate: func(_ context.Context, name, target string, input json.RawMessage) (map[string]any, error) {
		calls++
		if name != "browser" || target != "https://example.test/" || !strings.Contains(string(input), "max_pages") {
			t.Fatalf("unexpected delegate call: %s %s %s", name, target, input)
		}
		return map[string]any{
			"status": "completed", "session_id": "session-1", "verified_findings": 0,
			"observations": []any{map[string]any{"type": "check", "state": "verified_observation"}},
		}, nil
	}}
	req := RunRequest{ToolID: "browser", Operation: "run", Enabled: true, FromAgent: true, Input: json.RawMessage(`{"target_url":"https://example.test/","max_pages":3}`)}
	rejected := runner.Run(context.Background(), req)
	if rejected.Status != StatusRejected || !strings.Contains(rejected.Error, "authorization") || calls != 0 {
		t.Fatalf("unauthorized browser run: %+v calls=%d", rejected, calls)
	}
	req.Authorized = true
	result := runner.Run(context.Background(), req)
	if result.Status != StatusCompleted || calls != 1 || result.Summary["session_id"] != "session-1" || len(result.Observations) != 1 {
		t.Fatalf("authorized browser run: %+v calls=%d", result, calls)
	}
	if !strings.Contains(result.Note, "not verified findings") {
		t.Fatalf("browser result must preserve the finding boundary: %+v", result)
	}
}

func TestBrowserPlanSelectionUsesRenderedWebSignal(t *testing.T) {
	plan := BuildPlan(TargetProfile{Kinds: []string{"web_app"}, Endpoints: []string{"https://example.test/"}}, nil, PlanOptions{AllowAuthorized: true})
	selection, ok := selectedByTool(plan, "browser")
	if !ok || selection.Operation != "run" || selection.Phase != phaseDiscovery {
		t.Fatalf("browser was not selected for rendered web discovery: %+v", plan)
	}
	completed := BuildPlan(TargetProfile{Kinds: []string{"web_app"}}, []RunRecord{{ToolID: "browser", Operation: "run", Status: "completed"}}, PlanOptions{AllowAuthorized: true})
	if contains(selectedOps(completed), "browser/run") {
		t.Fatalf("completed browser campaign was selected again: %+v", completed)
	}
	if selection, ok := skippedByTool(completed, "browser"); !ok || !strings.Contains(selection.SkipReason, "already completed") {
		t.Fatalf("completed browser campaign lacks an explanation: %+v", selection)
	}
}
