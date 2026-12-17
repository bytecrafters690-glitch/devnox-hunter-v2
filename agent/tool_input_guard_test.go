package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// fakeTool builds a tool whose schema uses ARTEX's own helper (required stored as
// []string, enum as []string) — the exact shape the SDK's validator skips.
func fakeTool(called *bool) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "fake_write",
		Schema: obj(map[string]any{
			"summary": str("what to write"),
			"mode":    map[string]any{"type": "string", "enum": []string{"fast", "safe"}},
			"note":    str("optional"),
		}, "summary"),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			*called = true
			return actool.Text("ok"), nil
		},
	})
}

func TestToolInputGuardAcceptsValidCall(t *testing.T) {
	called := false
	g := guardPanic(fakeTool(&called))
	res, err := g.Call(context.Background(), json.RawMessage(`{"summary":"s","mode":"fast"}`), nil)
	if err != nil || res.IsError || !called {
		t.Fatalf("valid call: err=%v result=%+v called=%v", err, res, called)
	}
}

func TestToolInputGuardRejectsMissingRequired(t *testing.T) {
	called := false
	g := guardPanic(fakeTool(&called))
	res, err := g.Call(context.Background(), json.RawMessage(`{"mode":"fast"}`), nil)
	if err != nil {
		t.Fatalf("guard returned an error instead of a tool error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), `"summary"`) || !strings.Contains(res.Flatten(), "missing required") {
		t.Fatalf("result = %+v, want a missing-required tool error", res)
	}
	if called {
		t.Fatal("handler ran with a missing required argument")
	}
}

func TestToolInputGuardRejectsUnknownEnum(t *testing.T) {
	called := false
	g := guardPanic(fakeTool(&called))
	res, err := g.Call(context.Background(), json.RawMessage(`{"summary":"s","mode":"turbo"}`), nil)
	if err != nil {
		t.Fatalf("guard returned an error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "fast, safe") {
		t.Fatalf("result = %+v, want the allowed values listed", res)
	}
	if called {
		t.Fatal("handler ran with an out-of-enum argument")
	}
}

func TestToolInputGuardRejectsNonObject(t *testing.T) {
	called := false
	g := guardPanic(fakeTool(&called))
	for _, raw := range []string{`["summary"]`, `"summary"`, `42`} {
		res, err := g.Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil {
			t.Fatalf("%s: guard returned an error: %v", raw, err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "JSON object") {
			t.Fatalf("%s: result = %+v, want an object-shape error", raw, res)
		}
	}
	if called {
		t.Fatal("handler ran with a non-object argument")
	}
}

func TestToolInputGuardRejectsOversize(t *testing.T) {
	called := false
	g := guardPanic(fakeTool(&called))
	big, _ := json.Marshal(map[string]any{"summary": "s", "note": strings.Repeat("a", maxToolInputBytes)})
	res, err := g.Call(context.Background(), big, nil)
	if err != nil {
		t.Fatalf("guard returned an error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "over the") {
		t.Fatalf("result = %+v, want a size-cap error", res)
	}
	if called {
		t.Fatal("handler ran with an oversize argument")
	}
}

func TestToolInputGuardToleratesUnknownProperties(t *testing.T) {
	called := false
	g := guardPanic(fakeTool(&called))
	res, err := g.Call(context.Background(), json.RawMessage(`{"summary":"s","extra":{"a":1}}`), nil)
	if err != nil || res.IsError || !called {
		t.Fatalf("stray property: err=%v result=%+v called=%v", err, res, called)
	}
}

func TestToolInputGuardEmptyInputWithoutRequired(t *testing.T) {
	called := false
	tool := actool.Build(actool.Spec{
		Name:   "fake_read",
		Schema: obj(map[string]any{"limit": intp("cap")}),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			called = true
			return actool.Text("ok"), nil
		},
	})
	g := guardPanic(tool)
	res, err := g.Call(context.Background(), nil, nil)
	if err != nil || res.IsError || !called {
		t.Fatalf("empty input: err=%v result=%+v called=%v", err, res, called)
	}
}

func TestRequiredNamesHandlesBothForms(t *testing.T) {
	if got := requiredNames([]string{"a", "b"}); len(got) != 2 || got[0] != "a" {
		t.Fatalf("[]string form = %v", got)
	}
	if got := requiredNames([]any{"a", "", 3}); len(got) != 1 || got[0] != "a" {
		t.Fatalf("[]any form = %v", got)
	}
	if got := requiredNames(nil); got != nil {
		t.Fatalf("nil form = %v", got)
	}
}
