package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/attackgraph"
	"github.com/Autumn-27/artex/remediation"
	actool "github.com/Autumn-27/norma/tool"
)

// fix_plan is a read-only planning tool. It orders the recorded findings into
// fixes by root cause and by the attack paths they close. It never marks a fix
// as done: only a completed retest verdict of fixed can do that.
const fixPlanToolName = "fix_plan"

func (t *ToolSet) fixPlan() actool.CoreTool {
	return readTool(fixPlanToolName,
		"Plan what to fix first for a task, using its recorded findings and attack paths. Findings are grouped by root cause, choke points are chosen by the deterministic weighted coverage of compromised and hypothesis paths, and upstream exposure is ordered before deeper assets so a downstream fix is not re-exposed. Each action lists the paths it closes, its findings and assets, and generic non-destructive guidance. A fix is reported `verified_fixed` only when the latest completed retest verdict is `fixed`; `regressed` means a retest reproduced it. The model cannot set any of those states and no fix is claimed without evidence. Read-only: no traffic is sent and nothing is written.",
		obj(map[string]any{
			"task_id":         idp("task to plan; required outside a task, defaults to the current task inside one"),
			"max_items":       intp("maximum fix actions to return (default 20, capped at 100)"),
			"include_skipped": boolp("list disposed findings that need no fix (default false)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID         int64 `json:"task_id"`
				MaxItems       int   `json:"max_items"`
				IncludeSkipped bool  `json:"include_skipped"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID := a.TaskID
			if taskID <= 0 {
				taskID = t.taskID
			}
			if taskID <= 0 {
				return actool.Errorf("fix_plan needs a task: pass task_id, or call it from inside a task"), nil
			}
			input, err := t.graphInput(taskID)
			if err != nil {
				if errors.Is(err, errNoAssetStore) {
					return actool.Errorf("fix_plan is unavailable: " + err.Error()), nil
				}
				return actool.Errorf(fmt.Sprintf("cannot read the fix-plan facts for task %d: %v", taskID, err)), nil
			}
			graph := attackgraph.Build(*input, attackgraph.DefaultLimits())
			maxItems := a.MaxItems
			if maxItems <= 0 {
				maxItems = 20
			}
			if maxItems > 100 {
				maxItems = 100
			}
			res := remediation.Plan(remediation.Input{
				TaskID:   input.TaskID,
				Findings: input.Findings,
				Assets:   input.Assets,
				Graph:    graph,
			}, remediation.Options{MaxItems: maxItems})
			if !a.IncludeSkipped {
				res.Skipped = nil
			}
			return jsonResult(res)
		})
}
