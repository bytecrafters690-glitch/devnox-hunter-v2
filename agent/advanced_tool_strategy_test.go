package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// fakeStrategyRunner implements the full advanced-tool surface including the
// optional strategy engine, recording which capability each action reached.
type fakeStrategyRunner struct {
	calls []string
}

func (f *fakeStrategyRunner) AdvancedCatalog(context.Context) (any, error) {
	f.calls = append(f.calls, "list")
	return map[string]any{"tools": []any{}}, nil
}

func (f *fakeStrategyRunner) AdvancedHealth(context.Context, string) (any, error) {
	f.calls = append(f.calls, "health")
	return map[string]any{"ok": true}, nil
}

func (f *fakeStrategyRunner) RunAdvancedTool(context.Context, int64, string, string, json.RawMessage) (any, error) {
	f.calls = append(f.calls, "run")
	return map[string]any{"ran": true}, nil
}

func (f *fakeStrategyRunner) AdvancedPlan(context.Context, int64, json.RawMessage) (any, error) {
	f.calls = append(f.calls, "plan")
	return map[string]any{"kind": "plan"}, nil
}

func (f *fakeStrategyRunner) AdvancedHistory(context.Context, int64, int) (any, error) {
	f.calls = append(f.calls, "history")
	return map[string]any{"kind": "history"}, nil
}

func (f *fakeStrategyRunner) AdvancedStrategy(_ context.Context, taskID int64) (any, error) {
	f.calls = append(f.calls, "strategy")
	return map[string]any{"kind": "strategy", "task_id": taskID, "version": 3}, nil
}

func (f *fakeStrategyRunner) AdvancedStrategyRefresh(_ context.Context, taskID int64) (any, error) {
	f.calls = append(f.calls, "strategy_refresh")
	return map[string]any{"kind": "refresh", "task_id": taskID, "version": 4}, nil
}

func (f *fakeStrategyRunner) AdvancedStrategyNext(context.Context, int64) (any, error) {
	f.calls = append(f.calls, "strategy_next")
	return map[string]any{"decision": map[string]any{"action": "run", "tool_id": "jwt_tool"}}, nil
}

func (f *fakeStrategyRunner) AdvancedStrategyDecisions(context.Context, int64, int) (any, error) {
	f.calls = append(f.calls, "strategy_decisions")
	return map[string]any{"kind": "decisions", "count": 2}, nil
}

// fakeBaseRunner deliberately omits the optional strategy/planner surfaces.
type fakeBaseRunner struct{}

func (fakeBaseRunner) AdvancedCatalog(context.Context) (any, error) { return map[string]any{}, nil }
func (fakeBaseRunner) AdvancedHealth(context.Context, string) (any, error) {
	return map[string]any{}, nil
}
func (fakeBaseRunner) RunAdvancedTool(context.Context, int64, string, string, json.RawMessage) (any, error) {
	return map[string]any{}, nil
}

func callAdvanced(t *testing.T, ts *ToolSet, input string) (string, error) {
	t.Helper()
	tool := ts.advancedTool()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		return "", err
	}
	return res.Flatten(), nil
}

// Planner and worker reach the same strategy state through the same runner: both
// tool sets bound to one task read identical payloads.
func TestAdvancedToolStrategyActionsSharedByPlannerAndWorker(t *testing.T) {
	runner := &fakeStrategyRunner{}
	planner := NewToolSet(nil, "planner")
	planner.SetTaskID(77)
	planner.SetAdvancedRunner(runner)
	worker := NewToolSet(nil, "worker")
	worker.SetTaskID(77)
	worker.SetAdvancedRunner(runner)

	first, err := callAdvanced(t, planner, `{"action":"strategy"}`)
	if err != nil {
		t.Fatalf("planner strategy: %v", err)
	}
	second, err := callAdvanced(t, worker, `{"action":"strategy"}`)
	if err != nil {
		t.Fatalf("worker strategy: %v", err)
	}
	if first != second {
		t.Fatalf("planner and worker saw different strategy state:\n%s\n%s", first, second)
	}
	if !strings.Contains(first, `"version":3`) {
		t.Fatalf("strategy payload lost the version: %s", first)
	}

	for _, tc := range []struct{ action, want string }{
		{"strategy_refresh", `"kind":"refresh"`},
		{"strategy_next", `"action":"run"`},
		{"strategy_decisions", `"kind":"decisions"`},
	} {
		out, err := callAdvanced(t, worker, `{"action":"`+tc.action+`"}`)
		if err != nil {
			t.Fatalf("%s: %v", tc.action, err)
		}
		if !strings.Contains(out, tc.want) {
			t.Fatalf("%s output = %s, want %s", tc.action, out, tc.want)
		}
	}
	want := []string{"strategy", "strategy", "strategy_refresh", "strategy_next", "strategy_decisions"}
	if strings.Join(runner.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("capability calls = %v, want %v", runner.calls, want)
	}
}

// The strategy actions need a task context: without one the tool refuses
// instead of reading another task's state.
func TestAdvancedToolStrategyNeedsTask(t *testing.T) {
	runner := &fakeStrategyRunner{}
	ts := NewToolSet(nil, "worker")
	ts.SetAdvancedRunner(runner)
	out, err := callAdvanced(t, ts, `{"action":"strategy"}`)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out, "needs a task context") {
		t.Fatalf("no task guard: %s", out)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("a strategy read fired without a task: %v", runner.calls)
	}
}

// A host that wires only the base runner keeps list/health/run and gets an
// explicit unavailable error for the strategy actions.
func TestAdvancedToolStrategyUnavailableWithoutEngine(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(5)
	ts.SetAdvancedRunner(fakeBaseRunner{})
	out, err := callAdvanced(t, ts, `{"action":"strategy_refresh"}`)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out, "did not wire the strategy engine") {
		t.Fatalf("missing unavailable message: %s", out)
	}
}
