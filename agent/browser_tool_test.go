package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/advtool"
)

type browserToolRunner struct {
	calls     int
	taskID    int64
	toolID    string
	operation string
	input     json.RawMessage
	result    any
	err       error
}

func (r *browserToolRunner) AdvancedCatalog(context.Context) (any, error) {
	return map[string]any{"tools": []any{}}, nil
}

func (r *browserToolRunner) AdvancedHealth(context.Context, string) (any, error) {
	return map[string]any{"ok": true}, nil
}

func (r *browserToolRunner) RunAdvancedTool(_ context.Context, taskID int64, toolID, operation string, input json.RawMessage) (any, error) {
	r.calls++
	r.taskID, r.toolID, r.operation, r.input = taskID, toolID, operation, append(json.RawMessage(nil), input...)
	return r.result, r.err
}

func callBrowserPentest(t *testing.T, ts *ToolSet, input string) (string, bool, error) {
	t.Helper()
	result, err := ts.browserPentestTool().Call(context.Background(), json.RawMessage(input), nil)
	return result.Flatten(), result.IsError, err
}

func TestBrowserPentestSeededForExecutionAgents(t *testing.T) {
	var seed *ToolSeed
	for _, candidate := range BuiltinToolSeeds() {
		if candidate.Key == browserPentestToolName {
			copy := candidate
			seed = &copy
			break
		}
	}
	if seed == nil {
		t.Fatal("browser_pentest is not seeded")
	}
	if !strings.Contains(seed.Desc, "not claims a vulnerability is verified") && !strings.Contains(seed.Desc, "claims a vulnerability is verified") {
		t.Fatalf("seed does not explain the finding boundary: %s", seed.Desc)
	}
	if _, ok := seed.Schema["properties"].(map[string]any)["target_url"]; !ok {
		t.Fatalf("seed schema lacks target_url: %+v", seed.Schema)
	}
	for _, agent := range []string{"mainagent", "planner", "worker", "pentest"} {
		if !slices.Contains(seed.Agents, agent) {
			t.Errorf("browser_pentest is not bound to %s: %v", agent, seed.Agents)
		}
	}
}

func TestBrowserPentestRequiresHostAndTask(t *testing.T) {
	runner := &browserToolRunner{}
	ts := NewToolSet(nil, "worker")
	input := `{"target_url":"https://example.test/"}`
	if out, failed, err := callBrowserPentest(t, ts, input); err != nil || !failed || !strings.Contains(out, "unavailable") {
		t.Fatalf("missing runner: failed=%v err=%v out=%s", failed, err, out)
	}
	ts.SetAdvancedRunner(runner)
	if out, failed, err := callBrowserPentest(t, ts, input); err != nil || !failed || !strings.Contains(out, "task context") {
		t.Fatalf("missing task: failed=%v err=%v out=%s", failed, err, out)
	}
	if runner.calls != 0 {
		t.Fatalf("a refused call reached the runner: %d", runner.calls)
	}
}

func TestBrowserPentestRejectsInvalidInputBeforeDispatch(t *testing.T) {
	runner := &browserToolRunner{}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(42)
	ts.SetAdvancedRunner(runner)
	for _, input := range []string{
		`{}`,
		`{"target_url":" "}`,
		`{"target_url":"https://example.test/","javascript":"alert(1)"}`,
		`{"target_url":"https://example.test/","task_id":7}`,
		`{"target_url":42}`,
		`{"target_url":"https://example.test/",`,
	} {
		out, failed, err := callBrowserPentest(t, ts, input)
		if err != nil || !failed {
			t.Errorf("invalid input was accepted: %s (failed=%v err=%v out=%s)", input, failed, err, out)
		}
	}
	if runner.calls != 0 {
		t.Fatalf("invalid input reached the runner: %d", runner.calls)
	}
}

func TestBrowserPentestDispatchesBoundTaskAndReturnsObservations(t *testing.T) {
	runner := &browserToolRunner{result: map[string]any{
		"status": "completed", "session_id": "browser-session", "verified_findings": 0,
		"observations": []any{map[string]any{"state": "candidate", "type": "check"}},
	}}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(42)
	ts.SetAdvancedRunner(runner)
	out, failed, err := callBrowserPentest(t, ts, `{"target_url":"https://example.test/app","mode":"visible","max_pages":7,"max_actions":12,"max_minutes":3,"action_delay_ms":50,"viewport_width":1440,"viewport_height":900,"checks":["headers","forms"],"user_agent":"DEVNOX test","ignore_https_errors":true}`)
	if err != nil || failed {
		t.Fatalf("dispatch failed=%v err=%v out=%s", failed, err, out)
	}
	if runner.calls != 1 || runner.taskID != 42 || runner.toolID != "browser" || runner.operation != "run" {
		t.Fatalf("unexpected dispatch: %+v", runner)
	}
	var input map[string]any
	if err := json.Unmarshal(runner.input, &input); err != nil {
		t.Fatal(err)
	}
	if input["target_url"] != "https://example.test/app" || input["mode"] != "visible" || input["max_pages"] != float64(7) || input["ignore_https_errors"] != true {
		t.Fatalf("input was not preserved: %s", runner.input)
	}
	for _, want := range []string{`"session_id":"browser-session"`, `"verified_findings":0`, `"state":"candidate"`} {
		if !strings.Contains(out, want) {
			t.Errorf("result lacks %s: %s", want, out)
		}
	}
}

func TestBrowserPentestOmittedOptionsRetainPlannerDefaults(t *testing.T) {
	runner := &browserToolRunner{result: map[string]any{"status": "completed"}}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(42)
	ts.SetAdvancedRunner(runner)
	if out, failed, err := callBrowserPentest(t, ts, `{"target_url":"https://example.test/app"}`); err != nil || failed {
		t.Fatalf("dispatch failed=%v err=%v out=%s", failed, err, out)
	}
	var input map[string]any
	if err := json.Unmarshal(runner.input, &input); err != nil {
		t.Fatal(err)
	}
	if _, present := input["mode"]; present {
		t.Fatalf("zero-value mode was serialized instead of using the planner default: %s", runner.input)
	}
	tool, ok := advtool.Find("browser")
	if !ok {
		t.Fatal("browser tool is not registered")
	}
	invocation, err := advtool.Plan(tool, "run", runner.input, advtool.PlanEnv{})
	if err != nil {
		t.Fatalf("real planner rejected browser tool defaults: %v", err)
	}
	if invocation.Delegate != "browser" || invocation.Parser != "browser" || invocation.Target != "https://example.test/app" {
		t.Fatalf("unexpected browser invocation: %+v", invocation)
	}
}

func TestBrowserPentestPropagatesRunnerFailure(t *testing.T) {
	runner := &browserToolRunner{err: errors.New("target is blocked")}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(42)
	ts.SetAdvancedRunner(runner)
	out, failed, err := callBrowserPentest(t, ts, `{"target_url":"https://blocked.example/"}`)
	if err != nil || !failed || !strings.Contains(out, "target is blocked") {
		t.Fatalf("runner failure was hidden: failed=%v err=%v out=%s", failed, err, out)
	}
}
